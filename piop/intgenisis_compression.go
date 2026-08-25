package piop

import (
	"fmt"

	"arc-spruce.invalid/artifact/credential"

	"github.com/tuneinsight/lattigo/v4/ring"
)

const (
	intGenISISMSECompressionNone = 0
	intGenISISMSECompressionMax  = 3
	intGenISISMSECompressionMode = "ternary-carrier"
)

type intGenISISMSECompressionDescriptor struct {
	Encoding       string `json:"encoding"`
	Level          int    `json:"level"`
	PackWidth      int    `json:"pack_width"`
	Alphabet       int64  `json:"alphabet"`
	SourceDomain   string `json:"source_domain"`
	CarrierSet     string `json:"carrier_set"`
	DecodeDegree   int    `json:"decode_degree"`
	MembershipDeg  int    `json:"membership_degree"`
	CompressedRows int    `json:"compressed_rows,omitempty"`
}

type intGenISISMSECompressionSpec struct {
	Descriptor     intGenISISMSECompressionDescriptor
	DecodePolys    [][]uint64
	MembershipPoly []uint64
}

func intGenISISMSECompressionPackWidth(level int) (int, error) {
	if level < 0 {
		return 0, fmt.Errorf("invalid IntGenISIS M/s/e compression level %d", level)
	}
	if level == intGenISISMSECompressionNone {
		return 1, nil
	}
	if level > intGenISISMSECompressionMax {
		return 0, fmt.Errorf("IntGenISIS M/s/e compression level %d unsupported; supported levels are 0..%d", level, intGenISISMSECompressionMax)
	}
	return level + 1, nil
}

func intGenISISMSECompressionDescriptorForBound(level int, bound int64) (intGenISISMSECompressionDescriptor, error) {
	packWidth, err := intGenISISMSECompressionPackWidth(level)
	if err != nil {
		return intGenISISMSECompressionDescriptor{}, err
	}
	if bound <= 0 {
		return intGenISISMSECompressionDescriptor{}, fmt.Errorf("invalid IntGenISIS M/s/e bound %d", bound)
	}
	if level == intGenISISMSECompressionNone {
		sourceDomain := credential.IntGenISISDomainBoundedRange
		if bound == intGenISISTernaryBound {
			sourceDomain = credential.IntGenISISDomainTernary
		}
		return intGenISISMSECompressionDescriptor{
			Encoding:      "uncompressed",
			Level:         0,
			PackWidth:     1,
			Alphabet:      2*bound + 1,
			SourceDomain:  sourceDomain,
			CarrierSet:    "uncompressed",
			DecodeDegree:  1,
			MembershipDeg: intGenISISMembershipDegree(bound),
		}, nil
	}
	if err := rejectIntGenISISMSECompressionForBound(bound, level); err != nil {
		return intGenISISMSECompressionDescriptor{}, err
	}
	alphabet, err := packedMuCarrierAlphabetSize(intGenISISTernaryBound, packWidth)
	if err != nil {
		return intGenISISMSECompressionDescriptor{}, err
	}
	return intGenISISMSECompressionDescriptor{
		Encoding:      intGenISISMSECompressionMode,
		Level:         level,
		PackWidth:     packWidth,
		Alphabet:      alphabet,
		SourceDomain:  "ternary",
		CarrierSet:    fmt.Sprintf("0..%d", alphabet-1),
		DecodeDegree:  int(alphabet - 1),
		MembershipDeg: int(alphabet),
	}, nil
}

func newIntGenISISMSECompressionSpecForBound(q uint64, level int, bound int64) (intGenISISMSECompressionSpec, error) {
	desc, err := intGenISISMSECompressionDescriptorForBound(level, bound)
	if err != nil {
		return intGenISISMSECompressionSpec{}, err
	}
	if level == intGenISISMSECompressionNone {
		return intGenISISMSECompressionSpec{Descriptor: desc}, nil
	}
	decode, err := buildPackedMuCarrierDecodePolys(intGenISISTernaryBound, desc.PackWidth, q)
	if err != nil {
		return intGenISISMSECompressionSpec{}, err
	}
	member, err := buildPackedMuCarrierMembershipPoly(intGenISISTernaryBound, desc.PackWidth, q)
	if err != nil {
		return intGenISISMSECompressionSpec{}, err
	}
	return intGenISISMSECompressionSpec{
		Descriptor:     desc,
		DecodePolys:    decode,
		MembershipPoly: member,
	}, nil
}

func intGenISISCompressedCarrierCount(sourceRows, packWidth int) int {
	if sourceRows <= 0 || packWidth <= 1 {
		return 0
	}
	return (sourceRows + packWidth - 1) / packWidth
}

func intGenISISBuildTernaryCarrierRowMaterials(ringQ *ring.Ring, omega []uint64, sourceRows []intGenISISRowMaterial, packWidth int, interp *omegaInterpolationPlan, makeRowFromHead func([]uint64) *ring.Poly, name string) ([]intGenISISRowMaterial, error) {
	if ringQ == nil {
		return nil, fmt.Errorf("nil ring")
	}
	if len(omega) == 0 {
		return nil, fmt.Errorf("empty omega for %s carriers", name)
	}
	if packWidth <= 1 {
		return nil, fmt.Errorf("%s carrier pack width=%d is not compressed", name, packWidth)
	}
	if makeRowFromHead == nil {
		if interp == nil {
			var err error
			interp, err = newOmegaInterpolationPlan(omega, ringQ.Modulus[0])
			if err != nil {
				return nil, err
			}
		}
		makeRowFromHead = func(head []uint64) *ring.Poly {
			return interp.coeffPolyFromHead(ringQ, head)
		}
	}
	carrierCount := intGenISISCompressedCarrierCount(len(sourceRows), packWidth)
	out := make([]intGenISISRowMaterial, 0, carrierCount)
	q := ringQ.Modulus[0]
	sourceHeads := make([][]uint64, len(sourceRows))
	for i := range sourceRows {
		if len(sourceRows[i].Head) != len(omega) {
			if sourceRows[i].Poly == nil {
				return nil, fmt.Errorf("%s source row %d missing head", name, i)
			}
			head, err := rowHeadOnOmega(ringQ, omega, sourceRows[i].Poly, len(omega))
			if err != nil {
				return nil, fmt.Errorf("%s source row %d head: %w", name, i, err)
			}
			sourceHeads[i] = head
			continue
		}
		sourceHeads[i] = sourceRows[i].Head
	}
	for carrier := 0; carrier < carrierCount; carrier++ {
		head := make([]uint64, len(omega))
		for col := range omega {
			vals := make([]int64, packWidth)
			for lane := 0; lane < packWidth; lane++ {
				src := carrier*packWidth + lane
				if src >= len(sourceHeads) {
					vals[lane] = 0
					continue
				}
				v := centeredLift(sourceHeads[src][col]%q, q)
				if v < -intGenISISTernaryBound || v > intGenISISTernaryBound {
					return nil, fmt.Errorf("%s source row %d col %d value=%d outside ternary domain", name, src, col, v)
				}
				vals[lane] = v
			}
			code, err := encodePackedMuCarrier(vals, intGenISISTernaryBound)
			if err != nil {
				return nil, fmt.Errorf("%s carrier row %d col %d: %w", name, carrier, col, err)
			}
			head[col] = code % q
		}
		out = append(out, intGenISISRowMaterial{Poly: makeRowFromHead(head), Head: head})
	}
	return out, nil
}

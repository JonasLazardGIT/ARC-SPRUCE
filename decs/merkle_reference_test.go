package decs

import (
	"bytes"
	"fmt"

	"arc-spruce.invalid/artifact/internal/protocolid"
	"golang.org/x/crypto/sha3"
)

// buildMerkleTreeReferenceForTest keeps leaf hashing separate from the fused
// commitment path. It is a differential oracle, not production surface.
func buildMerkleTreeReferenceForTest(ctx CommitmentContext, leaves [][]byte, hashBytes int) (*merkleTree, error) {
	if err := ctx.Validate(); err != nil {
		return nil, err
	}
	if len(leaves) == 0 {
		return nil, fmt.Errorf("decs test: cannot build Merkle tree with no leaves")
	}
	if !IsSupportedHashBytes(hashBytes) {
		return nil, fmt.Errorf("decs test: invalid Merkle hash width %d", hashBytes)
	}
	for index := range leaves {
		if len(leaves[index]) != hashBytes {
			return nil, fmt.Errorf("decs test: leaf hash[%d] width=%d want=%d", index, len(leaves[index]), hashBytes)
		}
	}
	builder, err := newExactMerkleBuilder(ctx, len(leaves), hashBytes, 1)
	if err != nil {
		return nil, err
	}
	shake := sha3.NewShake256()
	var scratch []byte
	for index := range leaves {
		scratch = hashExactMerkleLeafInto(shake, scratch, builder.leafHashAt(index), builder.leafFramePrefix, len(leaves), index, leaves[index])
	}
	return builder.finishInternal()
}

func (mt *merkleTree) exactPathNodes(index int) ([][]byte, error) {
	if mt == nil || mt.nLeaves <= 0 || len(mt.exactHashes) != (2*mt.nLeaves-1)*mt.hashBytes {
		return nil, fmt.Errorf("decs test: exact-N Merkle path requested from incompatible tree")
	}
	if index < 0 || index >= mt.nLeaves {
		return nil, fmt.Errorf("decs test: exact-N Merkle leaf %d outside [0,%d)", index, mt.nLeaves)
	}
	node, start, end := 0, 0, mt.nLeaves
	rootDown := make([][]byte, 0, checkedMerkleDepthNoError(mt.nLeaves))
	for end-start > 1 {
		split, err := exactMerkleSplit(start, end)
		if err != nil {
			return nil, err
		}
		left := node + 1
		right := node + 2*(split-start)
		if index < split {
			rootDown = append(rootDown, append([]byte(nil), mt.exactHash(right)...))
			node, end = left, split
		} else {
			rootDown = append(rootDown, append([]byte(nil), mt.exactHash(left)...))
			node, start = right, split
		}
	}
	path := make([][]byte, len(rootDown))
	for index := range rootDown {
		path[len(rootDown)-1-index] = rootDown[index]
	}
	return path, nil
}

func merkleAuthenticationPathPositionsForTest(index, nLeaves int) ([]MerkleFrontierPosition, error) {
	if _, err := checkedMerkleDepth(nLeaves); err != nil {
		return nil, err
	}
	if index < 0 || index >= nLeaves {
		return nil, fmt.Errorf("decs test: exact-N Merkle leaf %d outside [0,%d)", index, nLeaves)
	}
	start, end := 0, nLeaves
	rootDown := make([]MerkleFrontierPosition, 0, checkedMerkleDepthNoError(nLeaves))
	for end-start > 1 {
		split, err := exactMerkleSplit(start, end)
		if err != nil {
			return nil, err
		}
		if index < split {
			rootDown = append(rootDown, MerkleFrontierPosition{Start: split, End: end})
			end = split
		} else {
			rootDown = append(rootDown, MerkleFrontierPosition{Start: start, End: split})
			start = split
		}
	}
	positions := make([]MerkleFrontierPosition, len(rootDown))
	for position := range rootDown {
		positions[len(rootDown)-1-position] = rootDown[position]
	}
	return positions, nil
}

func verifyMerklePathReferenceForTest(ctx CommitmentContext, nLeaves, index int, leafHash []byte, path [][]byte, root []byte) bool {
	if err := ctx.Validate(); err != nil || !IsSupportedHashBytes(len(root)) {
		return false
	}
	positions, err := merkleAuthenticationPathPositionsForTest(index, nLeaves)
	if err != nil || len(path) != len(positions) || len(leafHash) != len(root) {
		return false
	}
	shake := sha3.NewShake256()
	leafPrefix, err := commitmentFramePrefix(protocolid.ComponentMerkle, protocolid.PurposeLeaf, ctx)
	if err != nil {
		return false
	}
	nodePrefix, err := commitmentFramePrefix(protocolid.ComponentMerkle, protocolid.PurposeNode, ctx)
	if err != nil {
		return false
	}
	current := make([]byte, len(root))
	var scratch []byte
	scratch = hashExactMerkleLeafInto(shake, scratch, current, leafPrefix, nLeaves, index, leafHash)
	currentStart, currentEnd := index, index+1
	for pathIndex, position := range positions {
		if len(path[pathIndex]) != len(root) {
			return false
		}
		parentStart, parentSplit, parentEnd := 0, 0, 0
		var left, right []byte
		switch {
		case position.End == currentStart:
			parentStart, parentSplit, parentEnd = position.Start, currentStart, currentEnd
			left, right = path[pathIndex], current
		case currentEnd == position.Start:
			parentStart, parentSplit, parentEnd = currentStart, position.Start, position.End
			left, right = current, path[pathIndex]
		default:
			return false
		}
		expectedSplit, splitErr := exactMerkleSplit(parentStart, parentEnd)
		if splitErr != nil || expectedSplit != parentSplit {
			return false
		}
		next := make([]byte, len(root))
		scratch = hashExactMerkleNodeInto(shake, scratch, next, nodePrefix, nLeaves, parentStart, parentSplit, parentEnd, left, right)
		current = next
		currentStart, currentEnd = parentStart, parentEnd
	}
	return currentStart == 0 && currentEnd == nLeaves && bytes.Equal(current, root)
}

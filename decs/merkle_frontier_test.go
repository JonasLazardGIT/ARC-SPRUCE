package decs

import (
	"bytes"
	"fmt"
	"reflect"
	"testing"
)

func TestMerkleFrontierAdjacentAndNonPowerOfTwo(t *testing.T) {
	ctx := testCommitmentContext(CommitmentRoleMain, 0x71)
	const (
		nLeaves   = 13
		hashBytes = 21
	)
	leaves := make([][]byte, nLeaves)
	for i := range leaves {
		leaves[i] = bytes.Repeat([]byte{byte(i + 1)}, hashBytes)
	}
	tree, err := buildMerkleTreeReferenceForTest(ctx, leaves, hashBytes)
	if err != nil {
		t.Fatal(err)
	}
	indices := []int{2, 3, 12}
	positions, err := MerkleFrontierPositions(indices, nLeaves)
	if err != nil {
		t.Fatal(err)
	}
	wantPositions := []MerkleFrontierPosition{
		{Start: 0, End: 2},
		{Start: 4, End: 8},
		{Start: 8, End: 12},
	}
	if !reflect.DeepEqual(positions, wantPositions) {
		t.Fatalf("frontier positions=%v want=%v", positions, wantPositions)
	}
	for _, position := range positions {
		if position.End-position.Start == 1 && (position.Start == 2 || position.Start == 3) {
			t.Fatal("adjacent opened leaf was serialized as its sibling")
		}
	}
	frontier := frontierNodesFromTree(tree, positions)
	openedHashes := [][]byte{leaves[2], leaves[3], leaves[12]}
	if err := verifyMerkleFrontier(ctx, nLeaves, indices, openedHashes, frontier, tree.rootHashCopy()); err != nil {
		t.Fatalf("valid frontier rejected: %v", err)
	}

	t.Run("missing", func(t *testing.T) {
		if err := verifyMerkleFrontier(ctx, nLeaves, indices, openedHashes, frontier[:len(frontier)-1], tree.rootHashCopy()); err == nil {
			t.Fatal("missing frontier node accepted")
		}
	})
	t.Run("duplicate_or_surplus", func(t *testing.T) {
		bad := append(cloneByteRows(frontier), append([]byte(nil), frontier[0]...))
		if err := verifyMerkleFrontier(ctx, nLeaves, indices, openedHashes, bad, tree.rootHashCopy()); err == nil {
			t.Fatal("surplus duplicate frontier node accepted")
		}
	})
	t.Run("tamper", func(t *testing.T) {
		bad := cloneByteRows(frontier)
		bad[0][0] ^= 1
		if err := verifyMerkleFrontier(ctx, nLeaves, indices, openedHashes, bad, tree.rootHashCopy()); err == nil {
			t.Fatal("tampered frontier node accepted")
		}
	})
	t.Run("noncanonical_leaf_order", func(t *testing.T) {
		if _, err := MerkleFrontierPositions([]int{3, 2, 12}, nLeaves); err == nil {
			t.Fatal("noncanonical leaf order accepted")
		}
	})
}

func TestMerkleFrontierExactWorstCaseBound(t *testing.T) {
	for nLeaves := 2; nLeaves <= 13; nLeaves++ {
		maxOpened := 4
		if maxOpened > nLeaves {
			maxOpened = nLeaves
		}
		for opened := 1; opened <= maxOpened; opened++ {
			bound, err := MerkleFrontierWorstCaseNodes(nLeaves, opened)
			if err != nil {
				t.Fatalf("n=%d opened=%d: %v", nLeaves, opened, err)
			}
			indices := make([]int, opened)
			actualMax := -1
			var visit func(next, used int)
			visit = func(next, used int) {
				if used == opened {
					positions, posErr := MerkleFrontierPositions(indices, nLeaves)
					if posErr != nil {
						t.Fatalf("n=%d indices=%v: %v", nLeaves, indices, posErr)
					}
					if len(positions) > actualMax {
						actualMax = len(positions)
					}
					return
				}
				remaining := opened - used
				for value := next; value <= nLeaves-remaining; value++ {
					indices[used] = value
					visit(value+1, used+1)
				}
			}
			visit(0, 0)
			if bound != actualMax {
				t.Fatalf("n=%d opened=%d bound=%d exhaustive=%d", nLeaves, opened, bound, actualMax)
			}
		}
	}

	bound, err := MerkleFrontierWorstCaseNodes(688128, 18)
	if err != nil {
		t.Fatal(err)
	}
	if bound != 273 {
		t.Fatalf("BQ128 exact-N frontier bound=%d want=273", bound)
	}
	depth := checkedMerkleDepthNoError(688128)
	if bound >= 18*depth {
		t.Fatalf("derived bound=%d did not improve naive bound=%d", bound, 18*depth)
	}
	wfBound, err := MerkleFrontierWorstCaseNodes(327680, 9)
	if err != nil {
		t.Fatal(err)
	}
	if wfBound != 136 {
		t.Fatalf("WF128 exact-N frontier bound=%d want=136", wfBound)
	}
}

func TestExactNMerkleSingleLeaf(t *testing.T) {
	ctx := testCommitmentContext(CommitmentRoleMain, 0x74)
	leaf := bytes.Repeat([]byte{0x5a}, 24)
	tree, err := buildMerkleTreeReferenceForTest(ctx, [][]byte{leaf}, len(leaf))
	if err != nil {
		t.Fatal(err)
	}
	positions, err := MerkleFrontierPositions([]int{0}, 1)
	if err != nil || len(positions) != 0 {
		t.Fatalf("single-leaf frontier=%v err=%v", positions, err)
	}
	bound, err := MerkleFrontierWorstCaseNodes(1, 1)
	if err != nil || bound != 0 {
		t.Fatalf("single-leaf bound=%d err=%v", bound, err)
	}
	if err := verifyMerkleFrontier(ctx, 1, []int{0}, [][]byte{leaf}, nil, tree.rootHashCopy()); err != nil {
		t.Fatalf("single-leaf frontier rejected: %v", err)
	}
	if !verifyMerklePathReferenceForTest(ctx, 1, 0, leaf, nil, tree.rootHashCopy()) {
		t.Fatal("single-leaf path rejected")
	}
	badLeaf := append([]byte(nil), leaf...)
	badLeaf[0] ^= 1
	if verifyMerklePathReferenceForTest(ctx, 1, 0, badLeaf, nil, tree.rootHashCopy()) {
		t.Fatal("single-leaf path accepted a modified leaf")
	}
}

func TestExactNMerkleFusedLeafWrappingMatchesSeparate(t *testing.T) {
	ctx := testCommitmentContext(CommitmentRoleMain, 0x7a)
	for _, nLeaves := range []int{1, 8, 13, 257} {
		t.Run(fmt.Sprintf("n=%d", nLeaves), func(t *testing.T) {
			const hashBytes = 24
			leaves := make([][]byte, nLeaves)
			for index := range leaves {
				leaves[index] = bytes.Repeat([]byte{byte(index*29 + 7)}, hashBytes)
			}
			separate, err := buildMerkleTreeReferenceForTest(ctx, leaves, hashBytes)
			if err != nil {
				t.Fatal(err)
			}
			targets, err := newLeafHashTargets(ctx, nLeaves, hashBytes, 1)
			if err != nil {
				t.Fatal(err)
			}
			h := nilShake()
			var scratch []byte
			for index := range leaves {
				copy(targets.at(index), leaves[index])
				scratch = targets.wrapExactLeaf(h, scratch, index)
			}
			fused, err := targets.exact.finishInternal()
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(fused.rootHashCopy(), separate.rootHashCopy()) {
				t.Fatal("fused exact-N root differs from separate leaf wrapping")
			}
			for index := range leaves {
				fusedPath, err := fused.exactPathNodes(index)
				if err != nil {
					t.Fatal(err)
				}
				separatePath, err := separate.exactPathNodes(index)
				if err != nil {
					t.Fatal(err)
				}
				if !reflect.DeepEqual(fusedPath, separatePath) {
					t.Fatalf("leaf %d path differs", index)
				}
			}
		})
	}
}

func TestExactNMerkleBindsLeafCount(t *testing.T) {
	ctx := testCommitmentContext(CommitmentRoleMain, 0x73)
	for _, nLeaves := range []int{8, 13} {
		t.Run(fmt.Sprintf("n=%d", nLeaves), func(t *testing.T) {
			const hashBytes = 24
			leaves := make([][]byte, nLeaves)
			for i := range leaves {
				leaves[i] = bytes.Repeat([]byte{byte(0x40 + i)}, hashBytes)
			}
			exact, err := buildMerkleTreeReferenceForTest(ctx, leaves, hashBytes)
			if err != nil {
				t.Fatal(err)
			}
			indices := []int{1, nLeaves - 1}
			positions, err := MerkleFrontierPositions(indices, nLeaves)
			if err != nil {
				t.Fatal(err)
			}
			frontier := frontierNodesFromTree(exact, positions)
			opened := [][]byte{leaves[indices[0]], leaves[indices[1]]}
			if err := verifyMerkleFrontier(ctx, nLeaves, indices, opened, frontier, exact.rootHashCopy()); err != nil {
				t.Fatalf("exact-N frontier rejected: %v", err)
			}
			path, err := exact.exactPathNodes(indices[1])
			if err != nil {
				t.Fatal(err)
			}
			if !verifyMerklePathReferenceForTest(ctx, nLeaves, indices[1], leaves[indices[1]], path, exact.rootHashCopy()) {
				t.Fatal("exact-N authentication path rejected")
			}
			if nLeaves > 8 && verifyMerklePathReferenceForTest(ctx, nLeaves-1, indices[1], leaves[indices[1]], path, exact.rootHashCopy()) {
				t.Fatal("authentication path did not bind NLeaves")
			}
		})
	}
}

func TestExactMerkleLeafNodeGeometryCacheReusesImmutablePlan(t *testing.T) {
	const leaves = 12345
	first, err := exactMerkleLeafNodes(leaves, 2*leaves-1)
	if err != nil {
		t.Fatal(err)
	}
	second, err := exactMerkleLeafNodes(leaves, 2*leaves-1)
	if err != nil {
		t.Fatal(err)
	}
	if len(first) != leaves || len(second) != leaves || &first[0] != &second[0] {
		t.Fatal("exact Merkle leaf-node geometry was not reused")
	}
	seen := make(map[uint32]struct{}, leaves)
	for _, node := range first {
		if int(node) >= 2*leaves-1 {
			t.Fatalf("cached leaf node %d is out of range", node)
		}
		if _, duplicate := seen[node]; duplicate {
			t.Fatalf("cached leaf node %d is duplicated", node)
		}
		seen[node] = struct{}{}
	}
}

func TestExactNMerkleUsesImplicitPreorderArena(t *testing.T) {
	ctx := testCommitmentContext(CommitmentRoleMain, 0x75)
	for _, nLeaves := range []int{1, 2, 8, 13, 65} {
		t.Run(fmt.Sprintf("n=%d", nLeaves), func(t *testing.T) {
			const hashBytes = 24
			leaves := make([][]byte, nLeaves)
			for i := range leaves {
				leaves[i] = bytes.Repeat([]byte{byte(i*17 + 3)}, hashBytes)
			}
			tree, err := buildMerkleTreeReferenceForTest(ctx, leaves, hashBytes)
			if err != nil {
				t.Fatal(err)
			}
			if got, want := len(tree.exactHashes), (2*nLeaves-1)*hashBytes; got != want {
				t.Fatalf("hash arena bytes=%d want=%d", got, want)
			}
			for leaf := range leaves {
				path, pathErr := tree.exactPathNodes(leaf)
				if pathErr != nil {
					t.Fatal(pathErr)
				}
				if !verifyMerklePathReferenceForTest(ctx, nLeaves, leaf, leaves[leaf], path, tree.rootHashCopy()) {
					t.Fatalf("leaf %d path did not verify", leaf)
				}
			}
		})
	}
}

func TestVerifierPositionalFrontierRejectsMalformedEncoding(t *testing.T) {
	ctx := testCommitmentContext(CommitmentRoleMain, 0x72)
	prover, prepared := makeFormalProverAndDomain(t)
	root := commitForTest(t, prover, ctx, CommitOptions{})
	gamma, err := deriveGamma(ctx, root, prover.params.Eta, prover.rowCount(), prover.ringQ.Modulus[0])
	if err != nil {
		t.Fatal(err)
	}
	rRows, err := prover.BuildResponsePolynomials(gamma)
	if err != nil {
		t.Fatal(err)
	}
	indices := []int{2, 3, 12}
	opening, err := prover.EvalOpen(indices)
	if err != nil {
		t.Fatal(err)
	}
	verifier, err := NewPreparedVerifier(prover.ringQ, prover.rowCount(), prover.params, prepared, ctx)
	if err != nil {
		t.Fatal(err)
	}
	if !verifier.VerifyEvalAtFormalHash(root, gamma, rRows, opening, indices) {
		t.Fatal("canonical positional frontier opening did not verify")
	}
}

func frontierNodesFromTree(tree *merkleTree, positions []MerkleFrontierPosition) [][]byte {
	nodes := make([][]byte, len(positions))
	for i, position := range positions {
		node, err := tree.exactNodeHash(position)
		if err != nil {
			panic(err)
		}
		nodes[i] = node
	}
	return nodes
}

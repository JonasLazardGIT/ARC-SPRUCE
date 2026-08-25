package decs

import (
	"fmt"
	"sync"
	"sync/atomic"

	"arc-spruce.invalid/artifact/internal/protocolid"
	"golang.org/x/crypto/sha3"
)

// merkleTree is the exact-N binary Merkle tree of SHAKE-256 truncated hashes.
// The largest-lower-power split is defined in merkle_frontier.go.
type merkleTree struct {
	// exactHashes stores node hashes in canonical preorder. The
	// topology is implicit: for [start,end), left=node+1 and
	// right=node+2*(split-start), where split is exactMerkleSplit(start,end).
	// Keeping only the hash arena avoids retaining six machine words and one
	// slice header for every one of the 2*NLeaves-1 nodes.
	exactHashes []byte
	nLeaves     int
	hashBytes   int
}

type exactMerkleWork struct {
	node  int
	start int
	end   int
}

// exactMerkleBuilder owns the final preorder hash arena and the
// only temporary topology aid: one uint32 node index per logical leaf.
type exactMerkleBuilder struct {
	nLeaves         int
	hashBytes       int
	nodeCount       int
	workerCount     int
	hashStorage     []byte
	leafNodes       []uint32
	leafFramePrefix []byte
	nodeFramePrefix []byte
}

const exactMerkleLeafNodeCacheMaxBytes = 32 << 20

var exactMerkleLeafNodeCache = struct {
	sync.Mutex
	entries map[int][]uint32
	bytes   int
}{entries: make(map[int][]uint32)}

func exactMerkleLeafNodes(nLeaves, nodeCount int) ([]uint32, error) {
	exactMerkleLeafNodeCache.Lock()
	if cached := exactMerkleLeafNodeCache.entries[nLeaves]; cached != nil {
		exactMerkleLeafNodeCache.Unlock()
		return cached, nil
	}
	exactMerkleLeafNodeCache.Unlock()
	leafNodes := make([]uint32, nLeaves)
	for i := range leafNodes {
		leafNodes[i] = ^uint32(0)
	}
	visited := 0
	var build func(node, start, end int) error
	build = func(node, start, end int) error {
		if node < 0 || node >= nodeCount || start < 0 || start >= end || end > nLeaves {
			return fmt.Errorf("decs: invalid exact-N Merkle interval [%d,%d) at node %d", start, end, node)
		}
		visited++
		if end-start == 1 {
			leafNodes[start] = uint32(node)
			return nil
		}
		split, err := exactMerkleSplit(start, end)
		if err != nil {
			return err
		}
		if err := build(node+1, start, split); err != nil {
			return err
		}
		return build(node+2*(split-start), split, end)
	}
	if err := build(0, 0, nLeaves); err != nil {
		return nil, err
	}
	if visited != nodeCount {
		return nil, fmt.Errorf("decs: exact-N Merkle topology nodes=%d want=%d", visited, nodeCount)
	}
	entryBytes := len(leafNodes) * 4
	exactMerkleLeafNodeCache.Lock()
	if cached := exactMerkleLeafNodeCache.entries[nLeaves]; cached != nil {
		exactMerkleLeafNodeCache.Unlock()
		return cached, nil
	}
	if entryBytes <= exactMerkleLeafNodeCacheMaxBytes-exactMerkleLeafNodeCache.bytes {
		exactMerkleLeafNodeCache.entries[nLeaves] = leafNodes
		exactMerkleLeafNodeCache.bytes += entryBytes
	}
	exactMerkleLeafNodeCache.Unlock()
	return leafNodes, nil
}

func newExactMerkleBuilder(ctx CommitmentContext, nLeaves, hashBytes, workerCount int) (*exactMerkleBuilder, error) {
	if err := ctx.Validate(); err != nil {
		return nil, err
	}
	maxInt := int(^uint(0) >> 1)
	if nLeaves <= 0 || nLeaves > maxInt/2+1 {
		return nil, fmt.Errorf("decs: exact-N Merkle leaf count %d overflows node count", nLeaves)
	}
	nodeCount := 2*nLeaves - 1
	if uint64(nodeCount) > uint64(^uint32(0)) {
		return nil, fmt.Errorf("decs: exact-N Merkle topology exceeds uint32 node map")
	}
	if hashBytes <= 0 || nodeCount > maxInt/hashBytes {
		return nil, fmt.Errorf("decs: exact-N Merkle hash storage overflows int")
	}
	if workerCount <= 0 {
		return nil, fmt.Errorf("decs: exact-N Merkle worker count must be positive")
	}
	leafNodes, err := exactMerkleLeafNodes(nLeaves, nodeCount)
	if err != nil {
		return nil, err
	}
	leafPrefix, err := commitmentFramePrefix(protocolid.ComponentMerkle, protocolid.PurposeLeaf, ctx)
	if err != nil {
		return nil, err
	}
	nodePrefix, err := commitmentFramePrefix(protocolid.ComponentMerkle, protocolid.PurposeNode, ctx)
	if err != nil {
		return nil, err
	}
	builder := &exactMerkleBuilder{
		nLeaves: nLeaves, hashBytes: hashBytes, nodeCount: nodeCount,
		workerCount: workerCount,
		hashStorage: make([]byte, nodeCount*hashBytes), leafNodes: leafNodes,
		leafFramePrefix: leafPrefix, nodeFramePrefix: nodePrefix,
	}
	return builder, nil
}

func (b *exactMerkleBuilder) hashAt(node int) []byte {
	return b.hashStorage[node*b.hashBytes : (node+1)*b.hashBytes]
}

func (b *exactMerkleBuilder) leafHashAt(index int) []byte {
	node := int(b.leafNodes[index])
	if node < 0 || node >= b.nodeCount {
		panic("decs: inconsistent exact-N leaf topology")
	}
	return b.hashAt(node)
}

// wrapLeafHashInto applies the independent exact-N positional leaf hash in
// place. The canonical DECS leaf hash already occupies the final leaf arena
// slot; framing copies it to scratch before SHAKE overwrites that slot.
func (b *exactMerkleBuilder) wrapLeafHashInto(h sha3.ShakeHash, scratch []byte, index int) []byte {
	leaf := b.leafHashAt(index)
	return hashExactMerkleLeafInto(h, scratch, leaf, b.leafFramePrefix, b.nLeaves, index, leaf)
}

func (b *exactMerkleBuilder) finishInternal() (*merkleTree, error) {
	nLeaves := b.nLeaves
	hashAt := b.hashAt
	workers := b.workerCount
	cutDepth := 0
	for tasks := 1; tasks < workers*4; tasks <<= 1 {
		cutDepth++
	}
	tasks := make([]exactMerkleWork, 0, workers*4)
	skeleton := make([]exactMerkleWork, 0, workers*4)
	var cut func(node, start, end, depth int) error
	cut = func(node, start, end, depth int) error {
		if end-start <= 1 {
			return nil
		}
		if depth >= cutDepth {
			tasks = append(tasks, exactMerkleWork{node: node, start: start, end: end})
			return nil
		}
		split, err := exactMerkleSplit(start, end)
		if err != nil {
			return err
		}
		left := node + 1
		right := node + 2*(split-start)
		if err := cut(left, start, split, depth+1); err != nil {
			return err
		}
		if err := cut(right, split, end, depth+1); err != nil {
			return err
		}
		skeleton = append(skeleton, exactMerkleWork{node: node, start: start, end: end})
		return nil
	}
	if err := cut(0, 0, nLeaves, 0); err != nil {
		return nil, err
	}
	hashNode := func(h sha3.ShakeHash, scratch []byte, item exactMerkleWork) []byte {
		split, err := exactMerkleSplit(item.start, item.end)
		if err != nil {
			panic(err)
		}
		left := item.node + 1
		right := item.node + 2*(split-item.start)
		return hashExactMerkleNodeInto(h, scratch, hashAt(item.node), b.nodeFramePrefix, nLeaves, item.start, split, item.end, hashAt(left), hashAt(right))
	}
	var hashSubtree func(h sha3.ShakeHash, scratch []byte, node, start, end int) []byte
	hashSubtree = func(h sha3.ShakeHash, scratch []byte, node, start, end int) []byte {
		if end-start <= 1 {
			return scratch
		}
		split, err := exactMerkleSplit(start, end)
		if err != nil {
			panic(err)
		}
		left := node + 1
		right := node + 2*(split-start)
		scratch = hashSubtree(h, scratch, left, start, split)
		scratch = hashSubtree(h, scratch, right, split, end)
		return hashNode(h, scratch, exactMerkleWork{node: node, start: start, end: end})
	}
	if len(tasks) > 0 {
		if workers > len(tasks) {
			workers = len(tasks)
		}
		var next uint64
		var wg sync.WaitGroup
		wg.Add(workers)
		for worker := 0; worker < workers; worker++ {
			go func() {
				defer wg.Done()
				h := sha3.NewShake256()
				var scratch []byte
				for {
					index := int(atomic.AddUint64(&next, 1) - 1)
					if index >= len(tasks) {
						return
					}
					task := tasks[index]
					scratch = hashSubtree(h, scratch, task.node, task.start, task.end)
				}
			}()
		}
		wg.Wait()
	}
	h := sha3.NewShake256()
	var scratch []byte
	for _, item := range skeleton {
		scratch = hashNode(h, scratch, item)
	}
	return &merkleTree{
		exactHashes: b.hashStorage,
		nLeaves:     nLeaves,
		hashBytes:   b.hashBytes,
	}, nil
}

func (mt *merkleTree) rootHashCopy() []byte {
	if mt == nil {
		return nil
	}
	if mt.nLeaves <= 0 || mt.hashBytes <= 0 || len(mt.exactHashes) != (2*mt.nLeaves-1)*mt.hashBytes {
		return nil
	}
	return append([]byte(nil), mt.exactHash(0)...)
}

func (mt *merkleTree) exactHash(node int) []byte {
	if mt == nil || node < 0 || mt.hashBytes <= 0 || node >= 2*mt.nLeaves-1 {
		return nil
	}
	start := node * mt.hashBytes
	end := start + mt.hashBytes
	if start < 0 || end < start || end > len(mt.exactHashes) {
		return nil
	}
	return mt.exactHashes[start:end]
}

func hashExactMerkleLeafInto(h sha3.ShakeHash, scratch, out, prefix []byte, nLeaves, index int, leafHash []byte) []byte {
	scratch = append(scratch[:0], prefix...)
	scratch = appendUint64(scratch, uint64(nLeaves))
	scratch = appendUint64(scratch, uint64(index))
	scratch = appendUint64(scratch, uint64(index+1))
	scratch = appendUint32(scratch, uint32(len(out)))
	scratch = appendLengthPrefixed(scratch, leafHash)
	h.Reset()
	_, _ = h.Write(scratch)
	_, _ = h.Read(out)
	return scratch
}

func hashExactMerkleNodeInto(h sha3.ShakeHash, scratch, out, prefix []byte, nLeaves, start, split, end int, left, right []byte) []byte {
	scratch = append(scratch[:0], prefix...)
	scratch = appendUint64(scratch, uint64(nLeaves))
	scratch = appendUint64(scratch, uint64(start))
	scratch = appendUint64(scratch, uint64(split))
	scratch = appendUint64(scratch, uint64(end))
	scratch = appendUint64(scratch, uint64(split-start))
	scratch = appendUint64(scratch, uint64(end-split))
	scratch = appendUint32(scratch, uint32(len(out)))
	scratch = appendLengthPrefixed(scratch, left)
	scratch = appendLengthPrefixed(scratch, right)
	h.Reset()
	_, _ = h.Write(scratch)
	_, _ = h.Read(out)
	return scratch
}

func (mt *merkleTree) exactNodeHash(position MerkleFrontierPosition) ([]byte, error) {
	if mt == nil || len(mt.exactHashes) != (2*mt.nLeaves-1)*mt.hashBytes {
		return nil, fmt.Errorf("decs: exact-N Merkle node requested from incompatible tree")
	}
	idx, start, end := 0, 0, mt.nLeaves
	for idx >= 0 && idx < 2*mt.nLeaves-1 {
		if start == position.Start && end == position.End {
			return append([]byte(nil), mt.exactHash(idx)...), nil
		}
		if end-start <= 1 {
			break
		}
		split, err := exactMerkleSplit(start, end)
		if err != nil {
			return nil, err
		}
		left := idx + 1
		right := idx + 2*(split-start)
		if position.End <= split {
			idx, end = left, split
			continue
		}
		if position.Start >= split {
			idx, start = right, split
			continue
		}
		break
	}
	return nil, fmt.Errorf("decs: interval [%d,%d) is not an exact-N Merkle node", position.Start, position.End)
}

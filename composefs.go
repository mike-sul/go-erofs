package erofs

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"math/bits"
	"sort"
	"strings"

	"github.com/erofs/go-erofs/internal/disk"
)

// The composefs image format: an EROFS image with a fixed layout, preceded by
// a 32-byte header. The layout below is that of composefs format version 1 as
// mkcomposefs 1.0.8 writes it, so that the same tree gives the same bytes:
//
//   - the header, then the superblock, then the inodes, all from block 0;
//   - inodes breadth first, the children of a directory by name;
//   - an xattr that more than one inode has, once in a table after the inodes;
//   - the data of directories and of files stored in the image, after that;
//   - the earliest mtime as the build time, so that an inode with that mtime
//     and small enough numbers takes the 32-byte form.
//
// A file whose data is outside the image has 4-byte chunk entries that point
// nowhere. The image does not set the chunked-file feature flag, because
// libcomposefs does not.
const (
	cfsMagic         = 0xd078629a
	cfsHeaderVersion = 1
	cfsFlagHasACL    = 1
	cfsFormatVersion = 1

	// The most shared xattrs one inode refers to; further ones stay inline.
	cfsMaxSharedXattrs = 0x80

	// What libcomposefs accepts; anything beyond is an error here too.
	cfsMaxNameLen       = 255
	cfsMaxSymlinkLen    = 4095
	cfsMaxInlineContent = 5000
	cfsMaxChunks        = 1024
	cfsMaxXattrNameLen  = 255
	cfsMaxXattrValueLen = 0xFFFF
	cfsMaxXattrsLen     = 0xFFFF // all xattrs of one inode, as libcomposefs counts them

	// libcomposefs checks the length of a trusted.overlay. name before it
	// puts another "overlay." into it.
	cfsEscapedXattrPrefix = "trusted.overlay.overlay."
	cfsEscapeLen          = len("overlay.")

	cfsBlockSize = 4096
	cfsSlotSize  = 32

	featureCompatMtime       = 0x2
	featureCompatXattrFilter = 0x4
	xattrFilterSeed          = 0x25BBE08F
)

// cfsNode is one on-disk inode of a composefs image.
type cfsNode struct {
	e        *erofsEntry
	dirents  []cfsDirent // directories: every name, "." and ".." included, sorted
	xattrs   []cfsXattr  // sorted by key
	content  []byte      // regular file data stored in the image
	external bool        // regular file whose data is outside the image
	nlink    uint32
	ino      uint32
	nBlocks  int // whole data blocks
	tail     int // bytes stored after the inode
	compact  bool
	xattrLen int
	ipad     int // padding in front of the inode
	nid      uint64
}

type cfsDirent struct {
	name string
	node *cfsNode
}

type cfsXattr struct {
	key, value string
	shared     int // offset in the shared xattr table, or -1
}

func (n *cfsNode) mode() uint16 { return n.e.mode & disk.StatTypeMask }

// cfsOutBufferSize is the size of the buffer the image is written through.
const cfsOutBufferSize = 256 << 10

// cfsOut writes the image in order through a fixed-size buffer and counts the
// bytes, which the padding needs. A write error is kept by the buffer and
// returned by its Flush.
type cfsOut struct {
	w   *bufio.Writer
	pos int
}

func (o *cfsOut) Write(p []byte) (int, error) {
	o.pos += len(p)
	return o.w.Write(p)
}

func (o *cfsOut) write(p []byte)       { _, _ = o.Write(p) }
func (o *cfsOut) writeString(s string) { o.write([]byte(s)) }
func (o *cfsOut) zeros(n int)          { o.write(make([]byte, n)) }

// pad writes zeros up to the next multiple of align.
func (o *cfsOut) pad(align int) {
	if r := o.pos % align; r != 0 {
		o.zeros(align - r)
	}
}

// writeComposefs writes the tree under root as a composefs version 1 image.
func writeComposefs(out io.Writer, root *erofsEntry) error {
	order, err := cfsNodes(root)
	if err != nil {
		return err
	}

	minSec, minNs, hasACL := cfsEarliest(order)

	shared := cfsShareXattrs(order)
	sharedLen := 0
	for _, x := range shared {
		sharedLen += cfsXattrEntryLen(x.key, x.value)
	}

	inodesEnd, dataBlocks, err := cfsPlaceInodes(order, minSec, minNs)
	if err != nil {
		return err
	}
	dataStart := roundUp(inodesEnd+sharedLen, cfsBlockSize)

	buf := &cfsOut{w: bufio.NewWriterSize(out, cfsOutBufferSize)}
	var hdr [disk.SuperBlockOffset]byte
	binary.LittleEndian.PutUint32(hdr[0:], cfsMagic)
	binary.LittleEndian.PutUint32(hdr[4:], cfsHeaderVersion)
	if hasACL {
		binary.LittleEndian.PutUint32(hdr[8:], cfsFlagHasACL)
	}
	binary.LittleEndian.PutUint32(hdr[12:], cfsFormatVersion)
	buf.write(hdr[:])

	sb := disk.SuperBlock{
		MagicNumber:   disk.MagicNumber,
		FeatureCompat: featureCompatMtime | featureCompatXattrFilter,
		BlkSizeBits:   12,
		RootNid:       uint16(order[0].nid),
		Inos:          uint64(len(order)),
		BuildTime:     minSec,
		BuildTimeNs:   minNs,
		Blocks:        uint32(dataStart/cfsBlockSize + dataBlocks),
		MetaBlkAddr:   0,
		XattrBlkAddr:  uint32(inodesEnd / cfsBlockSize),
	}
	if err := binary.Write(buf, binary.LittleEndian, &sb); err != nil {
		return err
	}

	// Data blocks are handed out in inode order.
	nextBlock := dataStart / cfsBlockSize
	for _, n := range order {
		blk := 0
		if n.nBlocks > 0 {
			blk = nextBlock
			nextBlock += n.nBlocks
		}
		n.writeInode(buf, uint32(blk), inodesEnd%cfsBlockSize)
	}
	buf.pad(cfsSlotSize)
	for _, x := range shared {
		cfsWriteXattr(buf, x.key, x.value)
	}
	buf.pad(cfsBlockSize)
	for _, n := range order {
		n.writeDataBlocks(buf)
	}

	return buf.w.Flush()
}

// cfsEarliest returns the earliest mtime of the tree, which is the build time
// of the image, and whether any inode has an ACL.
func cfsEarliest(order []*cfsNode) (sec uint64, ns uint32, hasACL bool) {
	sec, ns = order[0].e.mtime, order[0].e.mtimeNs
	for _, n := range order {
		// Seconds are signed: a time before 1970 is the earliest.
		if int64(n.e.mtime) < int64(sec) || (n.e.mtime == sec && n.e.mtimeNs < ns) {
			sec, ns = n.e.mtime, n.e.mtimeNs
		}
		for _, x := range n.xattrs {
			if x.key == "system.posix_acl_access" || x.key == "system.posix_acl_default" {
				hasACL = true
			}
		}
	}
	return sec, ns, hasACL
}

// cfsPlaceInodes gives every inode its form, its padding and its nid. It
// returns the offset at which the inodes end and the number of data blocks
// they need.
func cfsPlaceInodes(order []*cfsNode, minSec uint64, minNs uint32) (inodesEnd, dataBlocks int, err error) {
	// Inodes start right after the superblock; nids count from the start of
	// the block.
	pos := disk.SuperBlockOffset + disk.SizeSuperBlock
	for _, n := range order {
		n.layoutData()
		// A device, fifo or socket stores no size, but the one the tree
		// gives it still counts here.
		size := n.e.size
		if n.mode() == disk.StatTypeDir || n.mode() == disk.StatTypeSymlink {
			size = n.size()
		}
		n.compact = n.e.mtime == minSec && n.e.mtimeNs == minNs &&
			n.nlink <= 0xFFFF && n.e.uid <= 0xFFFF && n.e.gid <= 0xFFFF &&
			size <= 0xFFFFFFFF
		n.xattrLen = n.xattrAreaLen()

		aligned := roundUp(pos, cfsSlotSize)
		n.ipad = aligned - pos
		pos = aligned
		extra := n.padForTail(pos)
		n.ipad += extra
		pos += extra
		if n.external && n.nBlocks > 0 {
			// libcomposefs moves the chunk entries to a block of their
			// own here, where a reader does not look for them.
			_, chunks := cfsChunking(n.e.size)
			return 0, 0, fmt.Errorf("mkfs: composefs: %s: no room for the %d chunk entries of a hole of %d bytes", n.e.path, chunks, n.e.size)
		}

		n.nid = uint64(pos / cfsSlotSize)
		dataBlocks += n.nBlocks
		pos += n.inodeLen() + n.xattrLen + n.tail
	}
	return roundUp(pos, cfsSlotSize), dataBlocks, nil
}

// cfsNodes returns the inodes of the tree in the order composefs stores
// them: breadth first, children by name. A hard-linked inode is stored at the
// name it was created under, the others being links to it; if that name is
// gone, at its first name in that order.
func cfsNodes(root *erofsEntry) ([]*cfsNode, error) {
	inodeOf := func(e *erofsEntry) *erofsEntry {
		if e.hardLinkPrimary != nil {
			return e.hardLinkPrimary
		}
		return e
	}
	created := map[*erofsEntry]*erofsEntry{} // inode -> the name it was created under
	var find func(e *erofsEntry)
	find = func(e *erofsEntry) {
		for _, c := range e.children {
			if !c.linkName {
				created[inodeOf(c)] = c
			}
			find(c)
		}
	}
	find(root)
	byInode := map[*erofsEntry]*cfsNode{}
	newNode := func(e *erofsEntry) (*cfsNode, error) {
		if err := cfsValidate(e); err != nil {
			return nil, err
		}
		n := &cfsNode{e: e, nlink: e.nlink}
		for k, v := range e.xattrs {
			n.xattrs = append(n.xattrs, cfsXattr{key: k, value: v, shared: -1})
		}
		sort.Slice(n.xattrs, func(i, j int) bool { return n.xattrs[i].key < n.xattrs[j].key })
		if n.mode() == disk.StatTypeReg && e.size > 0 {
			switch {
			case len(e.chunks) > 0:
				return nil, fmt.Errorf("mkfs: composefs: %s has data in another device", e.path)
			case e.metadataOnly:
				n.external = true
			case e.data == nil:
				return nil, fmt.Errorf("mkfs: composefs: %s has no data", e.path)
			default:
				n.content = make([]byte, e.size)
				if _, err := io.ReadFull(e.data, n.content); err != nil {
					return nil, fmt.Errorf("mkfs: composefs: read %s: %w", e.path, err)
				}
			}
		}
		return n, nil
	}

	if root.mode&disk.StatTypeMask != disk.StatTypeDir {
		return nil, fmt.Errorf("mkfs: composefs: the root is not a directory")
	}
	rootNode, err := newNode(root)
	if err != nil {
		return nil, err
	}
	order := []*cfsNode{rootNode}
	parents := map[*cfsNode]*cfsNode{rootNode: rootNode}
	for i := 0; i < len(order); i++ {
		n := order[i]
		if n.mode() != disk.StatTypeDir {
			continue
		}
		n.nlink = 2
		for _, c := range n.e.children { // sorted by name
			if len(c.name) > cfsMaxNameLen || strings.IndexByte(c.name, 0) >= 0 {
				return nil, fmt.Errorf("mkfs: composefs: %q: name longer than %d bytes or with a NUL", c.path, cfsMaxNameLen)
			}
			key := inodeOf(c)
			child, ok := byInode[key]
			if !ok {
				if child, err = newNode(c); err != nil {
					return nil, err
				}
				byInode[key] = child
			}
			if at, ok := created[key]; at == c || (!ok && parents[child] == nil) {
				parents[child] = n
				order = append(order, child)
			}
			if child.mode() == disk.StatTypeDir {
				n.nlink++
			}
			n.dirents = append(n.dirents, cfsDirent{c.name, child})
		}
		n.dirents = append(n.dirents, cfsDirent{".", n}, cfsDirent{"..", parents[n]})
		sort.Slice(n.dirents, func(a, b int) bool { return n.dirents[a].name < n.dirents[b].name })
	}
	for i, n := range order {
		n.ino = uint32(i)
	}
	return order, nil
}

// cfsValidate rejects an inode that libcomposefs would not write.
func cfsValidate(e *erofsEntry) error {
	switch e.mode & disk.StatTypeMask {
	case disk.StatTypeDir, disk.StatTypeChrdev, disk.StatTypeBlkdev, disk.StatTypeFifo, disk.StatTypeSock:
	case disk.StatTypeSymlink:
		if l := len(e.symTarget); l == 0 || l > cfsMaxSymlinkLen || strings.IndexByte(e.symTarget, 0) >= 0 {
			return fmt.Errorf("mkfs: composefs: %s: symlink target of %d bytes, want 1 to %d and no NUL", e.path, l, cfsMaxSymlinkLen)
		}
	case disk.StatTypeReg:
		if e.metadataOnly {
			// One block of chunk entries at most.
			if chunkBits, _ := cfsChunking(e.size); e.size > cfsMaxChunks<<chunkBits {
				return fmt.Errorf("mkfs: composefs: %s: a hole of %d bytes needs more than %d chunks", e.path, e.size, cfsMaxChunks)
			}
		} else if e.size > cfsMaxInlineContent {
			return fmt.Errorf("mkfs: composefs: %s: %d bytes of data in the image, at most %d", e.path, e.size, cfsMaxInlineContent)
		}
	default:
		return fmt.Errorf("mkfs: composefs: %s: invalid file type %#o", e.path, e.mode&disk.StatTypeMask)
	}

	total := disk.SizeXattrBodyHeader
	for k, v := range e.xattrs {
		l := len(k)
		if strings.HasPrefix(k, cfsEscapedXattrPrefix) {
			l -= cfsEscapeLen
		}
		if l == 0 || l > cfsMaxXattrNameLen || strings.IndexByte(k, 0) >= 0 {
			return fmt.Errorf("mkfs: composefs: %s: xattr name %q: want 1 to %d bytes and no NUL", e.path, k, cfsMaxXattrNameLen)
		}
		if len(v) > cfsMaxXattrValueLen {
			return fmt.Errorf("mkfs: composefs: %s: xattr %s: value of %d bytes, at most %d", e.path, k, len(v), cfsMaxXattrValueLen)
		}
		total += 2*disk.SizeXattrEntry - 1 + len(k) + len(v)
	}
	if total > cfsMaxXattrsLen {
		return fmt.Errorf("mkfs: composefs: %s: xattrs too large", e.path)
	}
	return nil
}

// cfsShareXattrs moves every xattr that more than one inode carries to the
// shared table and returns the table in its on-disk order.
func cfsShareXattrs(order []*cfsNode) []cfsXattr {
	type kv struct{ key, value string }
	count := map[kv]int{}
	for _, n := range order {
		for _, x := range n.xattrs {
			count[kv{x.key, x.value}]++
		}
	}
	var table []cfsXattr
	for k, c := range count {
		if c > 1 {
			table = append(table, cfsXattr{key: k.key, value: k.value})
		}
	}
	// Descending by key, then longer values first, then descending by value.
	sort.Slice(table, func(i, j int) bool {
		a, b := table[i], table[j]
		if a.key != b.key {
			return a.key > b.key
		}
		if len(a.value) != len(b.value) {
			return len(a.value) > len(b.value)
		}
		return a.value > b.value
	})
	offsets := map[kv]int{}
	off := 0
	for i := range table {
		offsets[kv{table[i].key, table[i].value}] = off
		off += cfsXattrEntryLen(table[i].key, table[i].value)
	}
	for _, n := range order {
		nShared := 0
		for i := range n.xattrs {
			x := &n.xattrs[i]
			if off, ok := offsets[kv{x.key, x.value}]; ok && nShared < cfsMaxSharedXattrs {
				x.shared = off
				nShared++
			}
		}
	}
	return table
}

// layoutData decides how much of the inode's data goes to whole blocks and
// how much is stored after the inode.
func (n *cfsNode) layoutData() {
	switch n.mode() {
	case disk.StatTypeDir:
		runs := n.direntRuns()
		last := 0
		for _, d := range runs[len(runs)-1] {
			last += disk.SizeDirent + len(d.name)
		}
		n.nBlocks = len(runs) - 1
		// Never more than half a block after the inode.
		if last > cfsBlockSize/2 {
			n.nBlocks++
			last = 0
		}
		n.tail = last
	case disk.StatTypeSymlink:
		n.tail = len(n.e.symTarget)
	case disk.StatTypeReg:
		switch {
		case n.content != nil:
			n.nBlocks = len(n.content) / cfsBlockSize
			n.tail = len(n.content) % cfsBlockSize
			if n.tail > cfsBlockSize/2 {
				n.nBlocks++
				n.tail = 0
			}
		case n.external:
			_, chunks := cfsChunking(n.e.size)
			n.tail = chunks * 4
		}
	}
}

// cfsChunking returns the chunk size, as a power of two, and the number of
// chunks for a file of the given size: as few chunks as the format allows.
func cfsChunking(size uint64) (chunkBits, chunks int) {
	chunkBits = bits.Len64(size - 1)
	if chunkBits < 12 {
		chunkBits = 12
	}
	if chunkBits-12 > disk.LayoutChunkFormatBits {
		chunkBits = disk.LayoutChunkFormatBits + 12
	}
	return chunkBits, int((size + 1<<chunkBits - 1) >> chunkBits)
}

// size is the inode's i_size.
func (n *cfsNode) size() uint64 {
	switch n.mode() {
	case disk.StatTypeDir:
		return uint64(n.nBlocks)*cfsBlockSize + uint64(n.tail)
	case disk.StatTypeReg:
		return n.e.size
	case disk.StatTypeSymlink:
		return uint64(len(n.e.symTarget))
	}
	return 0
}

func (n *cfsNode) inodeLen() int {
	if n.compact {
		return disk.SizeInodeCompact
	}
	return disk.SizeInodeExtended
}

func (n *cfsNode) xattrAreaLen() int {
	if len(n.xattrs) == 0 {
		return 0
	}
	l := disk.SizeXattrBodyHeader
	for _, x := range n.xattrs {
		if x.shared >= 0 {
			l += 4
		} else {
			l += cfsXattrEntryLen(x.key, x.value)
		}
	}
	return roundUp(l, 4)
}

// padForTail returns the padding to put in front of an inode at pos so that
// the data after it does not cross a block boundary. Data that cannot be made
// to fit moves to a block of its own.
func (n *cfsNode) padForTail(pos int) int {
	nonTail := n.inodeLen() + n.xattrLen
	total := nonTail + n.tail

	if n.mode() == disk.StatTypeSymlink {
		// Keep the target with the inode when they fit in one block.
		crosses := pos/cfsBlockSize != (pos+total-1)/cfsBlockSize
		if total/cfsBlockSize > 0 {
			n.nBlocks++
			n.tail = 0
		}
		if crosses {
			return roundUp(pos, cfsBlockSize) - pos
		}
		return 0
	}

	rem := cfsBlockSize - (pos+nonTail)%cfsBlockSize
	if rem >= n.tail {
		return 0
	}
	// Start the tail in the next block.
	pad := roundUp(rem, cfsSlotSize)
	if n.tail <= cfsBlockSize-(pos+nonTail+pad)%cfsBlockSize {
		return pad
	}
	n.nBlocks++
	n.tail = 0
	return roundUp(pos, cfsBlockSize) - pos
}

// writeInode writes the padding in front of the inode, the inode in its
// 32-byte or 64-byte form, its xattrs and what is stored right behind it: the
// chunk entries of a file without data, or the last bytes of the data.
// blkAddr is the first data block of the inode; sharedBase is the offset of
// the shared xattr table in its block.
func (n *cfsNode) writeInode(buf *cfsOut, blkAddr uint32, sharedBase int) {
	buf.zeros(n.ipad)

	layout := uint16(disk.LayoutFlatPlain)
	if n.tail > 0 {
		layout = disk.LayoutFlatInline
	}
	size := n.size()
	data := blkAddr
	switch n.mode() {
	case disk.StatTypeChrdev, disk.StatTypeBlkdev:
		data = n.e.rdev
	case disk.StatTypeReg:
		if n.external {
			layout = disk.LayoutChunkBased
			chunkBits, _ := cfsChunking(n.e.size)
			data = uint32(chunkBits - 12)
		}
	case disk.StatTypeSymlink:
		if n.nBlocks == 0 {
			size = uint64(n.tail)
		}
	}

	if n.compact {
		_ = binary.Write(buf, binary.LittleEndian, &disk.InodeCompact{
			Format:     layout << 1,
			XattrCount: xattrCount(n.xattrLen),
			Mode:       n.e.mode,
			Nlink:      uint16(n.nlink),
			Size:       uint32(size),
			InodeData:  data,
			Inode:      n.ino,
			UID:        uint16(n.e.uid),
			GID:        uint16(n.e.gid),
		})
	} else {
		_ = binary.Write(buf, binary.LittleEndian, &disk.InodeExtended{
			Format:     layout<<1 | 1,
			XattrCount: xattrCount(n.xattrLen),
			Mode:       n.e.mode,
			Size:       size,
			InodeData:  data,
			Inode:      n.ino,
			UID:        n.e.uid,
			GID:        n.e.gid,
			Mtime:      n.e.mtime,
			MtimeNs:    n.e.mtimeNs,
			Nlink:      n.nlink,
		})
	}

	if n.xattrLen > 0 {
		start := buf.pos
		filter := uint32(0)
		nShared := uint8(0)
		for _, x := range n.xattrs {
			index, suffix := cfsXattrIndex(x.key)
			filter |= 1 << (xxh32([]byte(suffix), xattrFilterSeed+uint32(index)) & 31)
			if x.shared >= 0 {
				nShared++
			}
		}
		_ = binary.Write(buf, binary.LittleEndian, &disk.XattrHeader{NameFilter: ^filter, SharedCount: nShared})
		for _, x := range n.xattrs {
			if x.shared >= 0 {
				_ = binary.Write(buf, binary.LittleEndian, uint32((sharedBase+x.shared)/4))
			}
		}
		for _, x := range n.xattrs {
			if x.shared < 0 {
				cfsWriteXattr(buf, x.key, x.value)
			}
		}
		buf.zeros(start + n.xattrLen - buf.pos)
	}

	if n.tail == 0 {
		return
	}
	switch n.mode() {
	case disk.StatTypeDir:
		_, tail := n.direntChunks()
		cfsWriteDirents(buf, tail)
	case disk.StatTypeSymlink:
		buf.writeString(n.e.symTarget)
	case disk.StatTypeReg:
		if n.external {
			// 4-byte chunk entries with no block: the data is elsewhere.
			buf.write(bytes.Repeat([]byte{0xff}, n.tail))
		} else {
			buf.write(n.content[len(n.content)-n.tail:])
		}
	}
}

func (n *cfsNode) writeDataBlocks(buf *cfsOut) {
	if n.nBlocks == 0 {
		return
	}
	switch n.mode() {
	case disk.StatTypeDir:
		blocks, _ := n.direntChunks()
		for _, b := range blocks {
			cfsWriteDirents(buf, b)
			buf.pad(cfsBlockSize)
		}
	case disk.StatTypeSymlink:
		buf.writeString(n.e.symTarget)
		buf.pad(cfsBlockSize)
	case disk.StatTypeReg:
		buf.write(n.content[:min(len(n.content), n.nBlocks*cfsBlockSize)])
		buf.pad(cfsBlockSize)
	}
}

// direntRuns splits the directory's names into runs that each fit one block.
// There is at least one: a directory always has "." and "..".
func (n *cfsNode) direntRuns() [][]cfsDirent {
	var runs [][]cfsDirent
	used, first := 0, 0
	for i, d := range n.dirents {
		l := disk.SizeDirent + len(d.name)
		if used+l > cfsBlockSize {
			runs = append(runs, n.dirents[first:i])
			used, first = 0, i
		}
		used += l
	}
	return append(runs, n.dirents[first:])
}

// direntChunks returns the runs that fill the directory's whole blocks and
// the run stored after the inode, which is nil when the last run has a block
// of its own.
func (n *cfsNode) direntChunks() (blocks [][]cfsDirent, tail []cfsDirent) {
	runs := n.direntRuns()
	if n.nBlocks == len(runs) {
		return runs, nil
	}
	return runs[:n.nBlocks], runs[n.nBlocks]
}

func cfsWriteDirents(buf *cfsOut, dirents []cfsDirent) {
	nameOff := len(dirents) * disk.SizeDirent
	for _, d := range dirents {
		_ = binary.Write(buf, binary.LittleEndian, &disk.Dirent{
			Nid:      d.node.nid,
			NameOff:  uint16(nameOff),
			FileType: d.node.e.erofsFileType,
		})
		nameOff += len(d.name)
	}
	for _, d := range dirents {
		buf.writeString(d.name)
	}
}

// cfsXattrIndex splits an xattr name into the index of its prefix and the
// rest of the name. It is xattrSplit without the lustre. prefix, which
// libcomposefs does not shorten.
func cfsXattrIndex(key string) (uint8, string) {
	if strings.HasPrefix(key, "lustre.") {
		return 0, key
	}
	return xattrSplit(key)
}

func cfsXattrEntryLen(key, value string) int {
	_, suffix := cfsXattrIndex(key)
	return roundUp(disk.SizeXattrEntry+len(suffix)+len(value), 4)
}

func cfsWriteXattr(buf *cfsOut, key, value string) {
	index, suffix := cfsXattrIndex(key)
	_ = binary.Write(buf, binary.LittleEndian, &disk.XattrEntry{
		NameLen:   uint8(len(suffix)),
		NameIndex: index,
		ValueLen:  uint16(len(value)),
	})
	buf.writeString(suffix)
	buf.writeString(value)
	buf.pad(4)
}

func roundUp(v, align int) int { return (v + align - 1) / align * align }

// xxh32 is the 32-bit xxHash, which EROFS uses for the xattr name filter.
func xxh32(b []byte, seed uint32) uint32 {
	const (
		p1 = 2654435761
		p2 = 2246822519
		p3 = 3266489917
		p4 = 668265263
		p5 = 374761393
	)
	round := func(acc, in uint32) uint32 {
		return bits.RotateLeft32(acc+in*p2, 13) * p1
	}
	n := len(b)
	var h uint32
	if n >= 16 {
		v1, v2, v3, v4 := seed+p1+p2, seed+p2, seed, seed-p1
		for ; len(b) >= 16; b = b[16:] {
			v1 = round(v1, binary.LittleEndian.Uint32(b[0:]))
			v2 = round(v2, binary.LittleEndian.Uint32(b[4:]))
			v3 = round(v3, binary.LittleEndian.Uint32(b[8:]))
			v4 = round(v4, binary.LittleEndian.Uint32(b[12:]))
		}
		h = bits.RotateLeft32(v1, 1) + bits.RotateLeft32(v2, 7) + bits.RotateLeft32(v3, 12) + bits.RotateLeft32(v4, 18)
	} else {
		h = seed + p5
	}
	h += uint32(n)
	for ; len(b) >= 4; b = b[4:] {
		h = bits.RotateLeft32(h+binary.LittleEndian.Uint32(b)*p3, 17) * p4
	}
	for _, c := range b {
		h = bits.RotateLeft32(h+uint32(c)*p5, 11) * p1
	}
	h ^= h >> 15
	h *= p2
	h ^= h >> 13
	h *= p3
	h ^= h >> 16
	return h
}

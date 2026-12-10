package erofs_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io/fs"
	"math"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	erofs "github.com/erofs/go-erofs"
	"github.com/erofs/go-erofs/internal/disk"
	"github.com/erofs/go-erofs/internal/erofstest"
)

// cfsTestTree builds one tree through the Writer and returns the image and
// the same tree as mkcomposefs reads it.
func cfsTestTree(t *testing.T) (image []byte, dumpFile string) {
	t.Helper()
	const mtime = 1700000000
	digest := func(i int) string { return fmt.Sprintf("%064x", i+1) }
	var dump strings.Builder
	var buf bytes.Buffer
	w := erofs.Create(&buf, erofs.WithComposefsV1())
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	stamp := func(name string, sec int64) {
		must(w.Chtimes(name, time.Unix(sec, 0), time.Unix(sec, 0)))
	}
	external := func(name string, size int64, i int, sec int64, nlink int) {
		d := digest(i)
		must(w.CreateHole(name, size))
		raw, err := hex.DecodeString(d)
		must(err)
		must(w.Setxattr(name, "trusted.overlay.metacopy", "\x00\x24\x00\x01"+string(raw)))
		must(w.Setxattr(name, "trusted.overlay.redirect", "/"+d[:2]+"/"+d[2:]))
		stamp(name, sec)
		fmt.Fprintf(&dump, "%s %d 100644 %d 0 0 0 %d.0 %s/%s - %s\n", name, size, nlink, sec, d[:2], d[2:], d)
	}

	// What mkcomposefs adds to every version 1 image.
	must(w.Setxattr("/", "trusted.overlay.opaque", "y"))
	stamp("/", mtime)
	for i := 0; i < 256; i++ {
		name := fmt.Sprintf("/%02x", i)
		must(w.Mknod(name, 0o020644, 0))
		stamp(name, mtime)
	}

	fmt.Fprintf(&dump, "/ 0 40755 2 0 0 0 %d.0 - - -\n", mtime)
	must(w.Mkdir("/dir", 0o755))
	stamp("/dir", mtime)
	fmt.Fprintf(&dump, "/dir 0 40755 2 0 0 0 %d.0 - - -\n", mtime)
	for i := 0; i < 300; i++ { // enough names to need directory blocks
		external(fmt.Sprintf("/dir/file-%03d", i), int64(1000+i), i%7, mtime, 1)
	}
	external("/big", 5<<30, 400, mtime, 1)
	external("/linked", 77, 401, mtime-5, 3)
	external("/old", 10, 402, -5, 1) // before 1970: the earliest mtime
	must(w.Link("/linked", "/dir/zz-link"))
	fmt.Fprintf(&dump, "/dir/zz-link 0 @120000 - - - - 0.0 /linked - -\n")

	f, err := w.Create("/inline")
	must(err)
	_, err = f.Write(bytes.Repeat([]byte("x"), 3000))
	must(err)
	must(f.Close())
	stamp("/inline", mtime)
	fmt.Fprintf(&dump, "/inline 3000 100644 1 0 0 0 %d.0 - %s -\n", mtime, strings.Repeat("x", 3000))

	must(w.Symlink("dir/file-000", "/sym"))
	stamp("/sym", mtime)
	fmt.Fprintf(&dump, "/sym 12 120777 1 0 0 0 %d.0 dir/file-000 - -\n", mtime)

	// A second level, with a further name of /linked in it.
	must(w.Mkdir("/dir/sub", 0o700))
	stamp("/dir/sub", mtime)
	fmt.Fprintf(&dump, "/dir/sub 0 40700 2 0 0 0 %d.0 - - -\n", mtime)
	external("/dir/sub/deep", 1, 403, mtime, 1)
	must(w.Link("/linked", "/dir/sub/link"))
	fmt.Fprintf(&dump, "/dir/sub/link 0 @120000 - - - - 0.0 /linked - -\n")

	// The other file types.
	for _, n := range []struct {
		name string
		mode uint16
		rdev uint32
	}{
		{"/fifo", 0o010644, 0},
		{"/sock", 0o140600, 0},
		{"/blk", 0o060660, 0x0801},
		{"/chr", 0o020666, 0x0105},
	} {
		must(w.Mknod(n.name, n.mode, n.rdev))
		stamp(n.name, mtime)
		fmt.Fprintf(&dump, "%s 0 %o 1 0 0 %d %d.0 - - -\n", n.name, n.mode, n.rdev, mtime)
	}

	// An owner and a time that need the 64-byte inode, and an ACL.
	const acl = "\x02\x00\x00\x00\x01\x00\x06\x00\xff\xff\xff\xff\x04\x00\x04\x00\xff\xff\xff\xff\x20\x00\x04\x00\xff\xff\xff\xff"
	must(w.Mkdir("/owned", 0o750))
	must(w.Chown("/owned", 70000, 80000))
	must(w.Chtimes("/owned", time.Unix(mtime, 123456789), time.Unix(mtime, 123456789)))
	must(w.Setxattr("/owned", "system.posix_acl_access", acl))
	must(w.Setxattr("/owned", "other.attr", "v"))
	fmt.Fprintf(&dump, "/owned 0 40750 2 70000 80000 0 %d.123456789 - - - system.posix_acl_access=", mtime)
	for _, b := range []byte(acl) {
		fmt.Fprintf(&dump, "\\x%02x", b)
	}
	dump.WriteString(" other.attr=v\n")

	// Two files with 129 xattrs in common: one more than an inode can
	// take from the shared table.
	for _, name := range []string{"/x1", "/x2"} {
		must(w.CreateHole(name, 0))
		stamp(name, mtime)
		fmt.Fprintf(&dump, "%s 0 100644 1 0 0 0 %d.0 - - -", name, mtime)
		for i := 0; i < 129; i++ {
			must(w.Setxattr(name, fmt.Sprintf("user.s%03d", i), "v"))
			fmt.Fprintf(&dump, " user.s%03d=v", i)
		}
		dump.WriteString("\n")
	}

	// A symlink target and file content that do not fit behind the inode.
	target := strings.Repeat("t", 4000)
	must(w.Symlink(target, "/long"))
	stamp("/long", mtime)
	fmt.Fprintf(&dump, "/long 4000 120777 1 0 0 0 %d.0 %s - -\n", mtime, target)
	f, err = w.Create("/inline2")
	must(err)
	_, err = f.Write(bytes.Repeat([]byte("y"), 4500))
	must(err)
	must(f.Close())
	stamp("/inline2", mtime)
	fmt.Fprintf(&dump, "/inline2 4500 100644 1 0 0 0 %d.0 - %s -\n", mtime, strings.Repeat("y", 4500))

	must(w.Close())
	return buf.Bytes(), dump.String()
}

// TestComposefsV1Golden pins the image of the test tree to the digest of the
// one mkcomposefs 1.0.8 writes for it.
func TestComposefsV1Golden(t *testing.T) {
	const want = "afee1ee7b9e96de32c06d141a51927f0ce8741e322c0a26cfa3ac4feafc03d0c"
	image, _ := cfsTestTree(t)
	if got := fmt.Sprintf("%x", sha256.Sum256(image)); got != want {
		t.Errorf("image sha256 %s, want %s", got, want)
	}
}

// TestComposefsV1ReadBack expects the image of the test tree to pass
// fsck.erofs and to read back as the tree that was written.
func TestComposefsV1ReadBack(t *testing.T) {
	image, _ := cfsTestTree(t)
	erofstest.FsckErofsBytes(t, image)
	img, err := erofs.Open(bytes.NewReader(image))
	if err != nil {
		t.Fatal(err)
	}

	stat := func(name string) *erofs.Stat {
		t.Helper()
		fi, err := fs.Stat(img, name)
		if err != nil {
			t.Fatal(err)
		}
		return fi.Sys().(*erofs.Stat)
	}
	names := 0
	err = fs.WalkDir(img, ".", func(_ string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		names++
		_, err = d.Info()
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	// The root, 256 devices, /dir with 300 files, a link and /dir/sub with
	// two names, and fourteen more in the root.
	if want := 1 + 256 + 1 + 300 + 1 + 3 + 14; names != want {
		t.Errorf("%d names, want %d", names, want)
	}

	big := stat("big")
	if big.Size != 5<<30 {
		t.Errorf("/big has size %d, want %d", big.Size, int64(5<<30))
	}
	if v := big.Xattrs["trusted.overlay.redirect"]; len(v) != 1+2+1+62 {
		t.Errorf("/big has redirect %q", v)
	}
	if a, b := stat("linked"), stat("dir/zz-link"); a.Ino != b.Ino || a.Nlink != 3 {
		t.Errorf("/linked is inode %d with %d links, /dir/zz-link is inode %d", a.Ino, a.Nlink, b.Ino)
	}
	if old := stat("old"); int64(old.Mtime) != -5 {
		t.Errorf("/old has mtime %d, want -5", int64(old.Mtime))
	}
	if data, err := fs.ReadFile(img, "inline"); err != nil || !bytes.Equal(data, bytes.Repeat([]byte("x"), 3000)) {
		t.Errorf("/inline reads %d bytes, error %v", len(data), err)
	}
	rl, ok := img.(interface {
		ReadLink(string) (string, error)
	})
	if !ok {
		t.Fatal("image does not expose ReadLink")
	}
	if target, err := rl.ReadLink("sym"); err != nil || target != "dir/file-000" {
		t.Errorf("/sym points to %q, error %v", target, err)
	}
}

// FuzzWriterComposefsV1 fuzzes a small tree in the composefs layout. A tree
// the layout refuses is not a failure; an image that is written has to pass
// fsck.erofs and read back.
func FuzzWriterComposefsV1(f *testing.F) {
	f.Add(uint8(3), uint64(1000), []byte("inline"), "user.a", []byte("v"), int64(1700000000), uint32(0))
	f.Add(uint8(200), uint64(5<<30), bytes.Repeat([]byte("x"), 4096), "trusted.overlay.overlay.b", []byte{}, int64(-5), uint32(70000))
	f.Add(uint8(0), uint64(1<<53), []byte{}, "security.selinux", bytes.Repeat([]byte("l"), 300), int64(0), uint32(1))
	f.Add(uint8(40), uint64(1018<<43), []byte("x"), "system.posix_acl_access", []byte("acl"), int64(1), uint32(65536))
	f.Add(uint8(1), uint64(1), []byte("x"), "trusted.overlay.redirect", []byte("v"), int64(1), uint32(0))

	f.Fuzz(func(t *testing.T, files uint8, holeSize uint64, inline []byte, key string, value []byte, mtime int64, uid uint32) {
		holeSize %= 1<<53 + 2
		if len(inline) > 5001 {
			inline = inline[:5001]
		}
		if uid > math.MaxInt32 {
			uid = math.MaxInt32
		}
		var buf bytes.Buffer
		w := erofs.Create(&buf, erofs.WithComposefsV1())
		errs := []error{
			w.Mkdir("/d", 0o755),
			w.Setxattr("/d", key, string(value)),
			w.CreateHole("/hole", int64(holeSize)),
			w.Setxattr("/hole", "trusted.overlay.redirect", "/ab/cd"),
			w.Setxattr("/hole", key, string(value)),
			w.Chown("/hole", int(uid), 0),
			w.Chtimes("/hole", time.Time{}, time.Unix(mtime, 0)),
			w.Link("/hole", "/d/link"),
			w.Symlink("hole", "/sym"),
		}
		for i := 0; i < int(files); i++ {
			name := fmt.Sprintf("/d/f%03d", i)
			errs = append(errs, w.CreateHole(name, int64(i)), w.Setxattr(name, "user.shared", "s"))
		}
		file, err := w.Create("/inline")
		errs = append(errs, err)
		if err == nil {
			_, err = file.Write(inline)
			errs = append(errs, err, file.Close())
		}
		errs = append(errs, w.Close())
		for _, err := range errs {
			if err != nil {
				return
			}
		}

		erofstest.FsckErofsBytes(t, buf.Bytes())
		img, err := erofs.Open(bytes.NewReader(buf.Bytes()))
		if err != nil {
			t.Fatal("Open:", err)
		}
		names := 0
		err = fs.WalkDir(img, ".", func(_ string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			names++
			_, err = d.Info()
			return err
		})
		if err != nil {
			t.Fatal("WalkDir:", err)
		}
		if want := 6 + int(files); names != want {
			t.Errorf("%d names, want %d", names, want)
		}
		hole, link := erofstest.Stat(t, img, "hole"), erofstest.Stat(t, img, "d/link")
		if hole.Size != int64(holeSize) || hole.UID != uid || int64(hole.Mtime) != mtime {
			t.Errorf("/hole has size %d, uid %d, mtime %d", hole.Size, hole.UID, int64(hole.Mtime))
		}
		if hole.Ino != link.Ino || hole.Nlink != 2 {
			t.Errorf("/hole is inode %d with %d links, /d/link is inode %d", hole.Ino, hole.Nlink, link.Ino)
		}
		if got, ok := hole.Xattrs[key]; !ok || got != string(value) {
			t.Errorf("/hole has xattr %q = %q, %v", key, got, ok)
		}
		if data, err := fs.ReadFile(img, "inline"); err != nil || !bytes.Equal(data, inline) {
			t.Errorf("/inline reads %d bytes, want %d, error %v", len(data), len(inline), err)
		}
	})
}

// TestComposefsV1MatchesMkcomposefs compares the image of the test tree with
// the one the installed mkcomposefs writes.
func TestComposefsV1MatchesMkcomposefs(t *testing.T) {
	mkcomposefs, err := exec.LookPath("mkcomposefs")
	if err != nil {
		t.Skip("mkcomposefs not found")
	}
	image, dump := cfsTestTree(t)
	tmp := t.TempDir()
	dumpPath, refPath := filepath.Join(tmp, "dump"), filepath.Join(tmp, "ref")
	if err := os.WriteFile(dumpPath, []byte(dump), 0o644); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command(mkcomposefs, "--min-version=1", "--max-version=1", "--from-file", dumpPath, refPath).CombinedOutput(); err != nil {
		t.Fatalf("mkcomposefs: %v: %s", err, out)
	}
	ref, err := os.ReadFile(refPath)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(image, ref) {
		i := 0
		for i < len(ref) && i < len(image) && ref[i] == image[i] {
			i++
		}
		t.Fatalf("image differs from mkcomposefs: %d bytes against %d, first difference at byte %d", len(image), len(ref), i)
	}
}

// TestComposefsV1CopyFromHardlink expects a hard-linked inode copied from
// another image to be stored at its first name, as one made with Link is.
func TestComposefsV1CopyFromHardlink(t *testing.T) {
	build := func(w *erofs.Writer) {
		t.Helper()
		for _, name := range []string{"/a", "/m"} {
			f, err := w.Create(name)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := f.Write([]byte(name)); err != nil {
				t.Fatal(err)
			}
			if err := f.Close(); err != nil {
				t.Fatal(err)
			}
		}
		if err := w.Link("/a", "/z"); err != nil {
			t.Fatal(err)
		}
		for _, name := range []string{"/", "/a", "/m"} {
			if err := w.Chtimes(name, time.Unix(100, 0), time.Unix(100, 0)); err != nil {
				t.Fatal(err)
			}
		}
		if err := w.Close(); err != nil {
			t.Fatal(err)
		}
	}
	var src, direct, copied bytes.Buffer
	build(erofs.Create(&src))
	build(erofs.Create(&direct, erofs.WithComposefsV1()))

	srcFS, err := erofs.Open(bytes.NewReader(src.Bytes()))
	if err != nil {
		t.Fatal(err)
	}
	w := erofs.Create(&copied, erofs.WithComposefsV1())
	if err := w.CopyFrom(srcFS); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(copied.Bytes(), direct.Bytes()) {
		t.Error("the copied tree gives another image than the same tree built with Link")
	}
}

// TestComposefsV1CopyFromImageHardlink is the same for the copy that reads
// the source image's inodes directly.
func TestComposefsV1CopyFromImageHardlink(t *testing.T) {
	build := func(w *erofs.Writer) {
		t.Helper()
		for _, err := range []error{
			w.CreateHole("/a", 10),
			w.CreateHole("/m", 20),
			w.Link("/a", "/z"),
			w.Close(),
		} {
			if err != nil {
				t.Fatal(err)
			}
		}
	}
	var src, direct, copied bytes.Buffer
	build(erofs.Create(&src))
	build(erofs.Create(&direct, erofs.WithComposefsV1()))

	srcFS, err := erofs.Open(bytes.NewReader(src.Bytes()))
	if err != nil {
		t.Fatal(err)
	}
	w := erofs.Create(&copied, erofs.WithComposefsV1())
	if err := w.CopyFrom(srcFS, erofs.MetadataOnly()); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(copied.Bytes(), direct.Bytes()) {
		t.Error("the copied tree gives another image than the same tree built with Link")
	}
}

// TestComposefsV1CopyFromImageOverExisting copies a second name of an inode
// over a path the Writer already has.
func TestComposefsV1CopyFromImageOverExisting(t *testing.T) {
	build := func(w *erofs.Writer) {
		t.Helper()
		for _, err := range []error{
			w.CreateHole("/a", 10),
			w.CreateHole("/m", 20),
			w.Link("/a", "/z"),
			w.Close(),
		} {
			if err != nil {
				t.Fatal(err)
			}
		}
	}
	var src, direct, copied bytes.Buffer
	build(erofs.Create(&src))
	build(erofs.Create(&direct, erofs.WithComposefsV1()))

	srcFS, err := erofs.Open(bytes.NewReader(src.Bytes()))
	if err != nil {
		t.Fatal(err)
	}
	w := erofs.Create(&copied, erofs.WithComposefsV1())
	for _, err := range []error{w.CreateHole("/z", 30), w.CopyFrom(srcFS, erofs.MetadataOnly()), w.Close()} {
		if err != nil {
			t.Fatal(err)
		}
	}
	if !bytes.Equal(copied.Bytes(), direct.Bytes()) {
		t.Error("the copied tree gives another image than the same tree built with Link")
	}
}

// TestComposefsV1ChunkEntriesNeedRoom expects an error where libcomposefs
// writes the chunk entries of a hole apart from its inode.
func TestComposefsV1ChunkEntriesNeedRoom(t *testing.T) {
	var buf bytes.Buffer
	w := erofs.Create(&buf, erofs.WithComposefsV1())
	// 1018 chunk entries after an inode and xattrs of 124 bytes.
	for _, err := range []error{
		w.CreateHole("/f", 1018<<43),
		w.Setxattr("/f", "trusted.overlay.metacopy", ""),
		w.Setxattr("/f", "user.a", strings.Repeat("x", 20)),
	} {
		if err != nil {
			t.Fatal(err)
		}
	}
	err := w.Close()
	if err == nil || buf.Len() != 0 {
		t.Fatalf("Close: %v after %d bytes, want an error and nothing written", err, buf.Len())
	}
	if !strings.Contains(err.Error(), "1018 chunk entries") {
		t.Errorf("Close: %v, want the 1018 chunk entries named", err)
	}
}

// TestComposefsV1RemovedFirstName expects an inode whose first name is gone
// to be laid out as if it had been created under the name that is left.
func TestComposefsV1RemovedFirstName(t *testing.T) {
	var linked, plain bytes.Buffer
	w := erofs.Create(&linked, erofs.WithComposefsV1())
	for _, err := range []error{
		w.CreateHole("/z", 10),
		w.CreateHole("/m", 20),
		w.Link("/z", "/a"),
		w.Remove("/z"),
		w.Close(),
	} {
		if err != nil {
			t.Fatal(err)
		}
	}
	w = erofs.Create(&plain, erofs.WithComposefsV1())
	for _, err := range []error{w.CreateHole("/a", 10), w.CreateHole("/m", 20), w.Close()} {
		if err != nil {
			t.Fatal(err)
		}
	}
	if !bytes.Equal(linked.Bytes(), plain.Bytes()) {
		t.Error("removing the first name gives another image than creating the file under the name left")
	}
}

func TestComposefsV1Progress(t *testing.T) {
	var buf bytes.Buffer
	w := erofs.Create(&buf, erofs.WithComposefsV1())
	f, err := w.Create("/f")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.Write([]byte("data")); err != nil {
		t.Fatal(err)
	}
	for _, err := range []error{f.Close(), w.CreateHole("/h", 10), w.Close()} {
		if err != nil {
			t.Fatal(err)
		}
	}
	if p := w.Progress(); p.Entries != 2 || p.EntriesWritten != 2 || p.DataBytes != 4 || p.DataBytesWritten != 4 {
		t.Errorf("Progress() = %+v, want 2 entries and 4 bytes, all written", p)
	}
}

func TestComposefsV1RejectsOptions(t *testing.T) {
	dataFile, err := os.Create(filepath.Join(t.TempDir(), "data"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = dataFile.Close() })
	for name, opt := range map[string]erofs.CreateOpt{
		"WithNoInlineData": erofs.WithNoInlineData(),
		"WithBuildTime":    erofs.WithBuildTime(1, 0),
		"WithBuildTime(0)": erofs.WithBuildTime(0, 0),
		"WithBlockSize":    erofs.WithBlockSize(512),
		"WithDataFile":     erofs.WithDataFile(dataFile),
	} {
		// The option is refused whichever side of WithComposefsV1 it is on.
		for _, opts := range [][]erofs.CreateOpt{{erofs.WithComposefsV1(), opt}, {opt, erofs.WithComposefsV1()}} {
			var buf bytes.Buffer
			if err := erofs.Create(&buf, opts...).Close(); err == nil {
				t.Errorf("%s: no error", name)
			}
		}
	}
}

func TestComposefsV1BuildTimeBefore1970(t *testing.T) {
	var buf bytes.Buffer
	w := erofs.Create(&buf, erofs.WithComposefsV1())
	if err := w.Chtimes("/", time.Unix(0, 0), time.Unix(0, 0)); err != nil {
		t.Fatal(err)
	}
	if err := w.CreateHole("/f", 0); err != nil {
		t.Fatal(err)
	}
	if err := w.Chtimes("/f", time.Unix(-1, 0), time.Unix(-1, 0)); err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	var sb disk.SuperBlock
	if err := binary.Read(bytes.NewReader(buf.Bytes()[disk.SuperBlockOffset:]), binary.LittleEndian, &sb); err != nil {
		t.Fatal(err)
	}
	if int64(sb.BuildTime) != -1 {
		t.Errorf("build time %d, want -1", int64(sb.BuildTime))
	}
}

// TestComposefsV1Rejects feeds the Writer what libcomposefs refuses to write.
func TestComposefsV1Rejects(t *testing.T) {
	long := func(n int) string { return strings.Repeat("x", n) }
	for _, tc := range []struct {
		name string
		add  func(w *erofs.Writer) error
	}{
		{"name of 256 bytes", func(w *erofs.Writer) error { return w.CreateHole("/"+long(256), 0) }},
		{"symlink target of 4096 bytes", func(w *erofs.Writer) error { return w.Symlink(long(4096), "/l") }},
		{"empty symlink target", func(w *erofs.Writer) error { return w.Symlink("", "/l") }},
		{"hole of more than 1024 chunks", func(w *erofs.Writer) error { return w.CreateHole("/f", 1<<53+1) }},
		{"5001 bytes of data", func(w *erofs.Writer) error {
			f, err := w.Create("/f")
			if err != nil {
				return err
			}
			if _, err := f.Write(make([]byte, 5001)); err != nil {
				return err
			}
			return f.Close()
		}},
		{"xattr value of 65536 bytes", func(w *erofs.Writer) error { return w.Setxattr("/", "user.a", long(65536)) }},
		{"xattr name of 256 bytes", func(w *erofs.Writer) error { return w.Setxattr("/", "user."+long(251), "") }},
		{"empty xattr name", func(w *erofs.Writer) error { return w.Setxattr("/", "", "v") }},
		{"escaped xattr name of 256 bytes before the escape", func(w *erofs.Writer) error {
			return w.Setxattr("/", "trusted.overlay.overlay."+long(240), "")
		}},
		{"NUL in a name", func(w *erofs.Writer) error { return w.CreateHole("/a\x00b", 0) }},
		{"NUL in a symlink target", func(w *erofs.Writer) error { return w.Symlink("a\x00b", "/l") }},
		{"NUL in an xattr name", func(w *erofs.Writer) error { return w.Setxattr("/", "user.a\x00b", "v") }},
		{"xattrs of 64 KiB in all", func(w *erofs.Writer) error {
			if err := w.Setxattr("/", "user.a", long(40000)); err != nil {
				return err
			}
			return w.Setxattr("/", "user.b", long(40000))
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var buf bytes.Buffer
			w := erofs.Create(&buf, erofs.WithComposefsV1())
			err := tc.add(w)
			if err == nil {
				err = w.Close()
			}
			if err == nil {
				t.Fatalf("no error; wrote %d bytes", buf.Len())
			}
			if buf.Len() != 0 {
				t.Errorf("wrote %d bytes before failing with: %v", buf.Len(), err)
			}
			t.Log(err)
		})
	}
}

// TestComposefsV1AtLimits writes the largest values the Writer accepts.
func TestComposefsV1AtLimits(t *testing.T) {
	long := func(n int) string { return strings.Repeat("x", n) }
	var buf bytes.Buffer
	w := erofs.Create(&buf, erofs.WithComposefsV1())
	f, err := w.Create("/" + long(255))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.Write(make([]byte, 5000)); err != nil {
		t.Fatal(err)
	}
	for _, err := range []error{
		f.Close(),
		w.Symlink(long(4095), "/l"),
		w.CreateHole("/h", 1<<53),
		w.Setxattr("/l", "user."+long(250), long(32000)),
		w.Setxattr("/l", "trusted.overlay.overlay."+long(239), ""), // 255 bytes before the escape
		w.Close(),
	} {
		if err != nil {
			t.Fatal(err)
		}
	}
}

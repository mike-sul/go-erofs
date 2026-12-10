package erofs_test

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"io/fs"
	"log"
	"os"
	"time"

	erofs "github.com/erofs/go-erofs"
)

func ExampleOpen() {
	f, err := os.Open("testdata/basic-default.erofs")
	if err != nil {
		log.Fatal(err)
	}

	img, err := erofs.Open(f)
	if err != nil {
		_ = f.Close()
		log.Fatal(err)
	}
	defer func() { _ = f.Close() }()

	_ = fs.WalkDir(img, ".", func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		fmt.Println(path)
		return nil
	})
}

func ExampleCreate() {
	var buf testBuffer
	w := erofs.Create(&buf)

	f, err := w.Create("/hello.txt")
	if err != nil {
		log.Fatal(err)
	}
	if _, err := f.Write([]byte("hello world\n")); err != nil {
		log.Fatal(err)
	}
	if err := f.Close(); err != nil {
		log.Fatal(err)
	}

	if err := w.Mkdir("/dir", 0o755); err != nil {
		log.Fatal(err)
	}

	if err := w.Close(); err != nil {
		log.Fatal(err)
	}

	// Read back
	img, err := erofs.Open(bytes.NewReader(buf.Bytes()))
	if err != nil {
		log.Fatal(err)
	}

	data, err := fs.ReadFile(img, "hello.txt")
	if err != nil {
		log.Fatal(err)
	}
	fmt.Print(string(data))
	// Output: hello world
}

// A composefs image of three names, two of them one file:
//
//	/d/x  a file
//	/e    a hard link to /d/x
//	/f    another file
//
// The image is the one cfsctl and mkcomposefs write for this tree.
func ExampleWithComposefsV1() {
	var buf bytes.Buffer
	w := erofs.Create(&buf, erofs.WithComposefsV1())
	must := func(err error) {
		if err != nil {
			log.Fatal(err)
		}
	}
	file := func(name, content string) {
		f, err := w.Create(name)
		must(err)
		_, err = f.Write([]byte(content))
		must(err)
		must(f.Close())
		must(w.Chmod(name, 0o644))
	}
	epoch := time.Unix(0, 0)

	must(w.Mkdir("/d", 0o755))
	file("/d/x", "hello\n")
	must(w.Link("/d/x", "/e")) // the inode stays at /d/x
	file("/f", "other\n")
	for _, name := range []string{"/", "/d", "/d/x", "/f"} {
		must(w.Chtimes(name, epoch, epoch))
	}

	// What composefs adds to the root of every version 1 image.
	must(w.Setxattr("/", "trusted.overlay.opaque", "y"))
	for i := 0; i < 256; i++ {
		name := fmt.Sprintf("/%02x", i)
		must(w.Mknod(name, 0o020644, 0))
		must(w.Chtimes(name, epoch, epoch))
	}
	must(w.Close())

	fmt.Printf("%x\n", sha256.Sum256(buf.Bytes()))
	// Output: f9c54fd63cac903d088339114c49cda8d0d1419a0bf9663705f9c844b79628bf
}

package g3fc_test

import (
	"context"
	"fmt"
	"os"
	"path/filepath"

	g3fc "github.com/guimaraeslucas/g3fc/golang/v2"
)

func ExampleCreate() {
	ctx := context.Background()
	tmpDir, err := os.MkdirTemp("", "g3fc-example-*")
	if err != nil {
		panic(err)
	}
	defer os.RemoveAll(tmpDir)

	docPath := filepath.Join(tmpDir, "hello.txt")
	if err := os.WriteFile(docPath, []byte("Hello from G3FC v2.0!"), 0o644); err != nil {
		panic(err)
	}

	archivePath := filepath.Join(tmpDir, "example.g3fc")
	opts := g3fc.DefaultCreateOptions()
	opts.Password = []byte("example-password")
	opts.KDFMemoryKiB = g3fc.MinKDFMemoryKiB
	opts.KDFIterations = g3fc.MinKDFIterations
	opts.KDFParallelism = 1

	summary, err := g3fc.Create(ctx, archivePath, []string{docPath}, opts)
	if err != nil {
		panic(err)
	}

	ar, err := g3fc.Open(ctx, archivePath, g3fc.OpenOptions{Password: []byte("example-password")})
	if err != nil {
		panic(err)
	}
	defer ar.Close()

	data, err := ar.ReadFile(ctx, "hello.txt", g3fc.Limits{})
	if err != nil {
		panic(err)
	}
	fmt.Printf("files=%d content=%s\n", summary.FilesAdded, string(data))
	// Output: files=1 content=Hello from G3FC v2.0!
}

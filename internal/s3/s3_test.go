package s3

import (
	"context"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"
)

// The "get-vanilla" case of AWS's Signature V4 test suite.
func TestSignV4Vector(t *testing.T) {
	req, _ := http.NewRequest(http.MethodGet, "https://example.amazonaws.com/", nil)
	sign(req, "AKIDEXAMPLE", "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY", "us-east-1", "service", time.Date(2015, 8, 30, 12, 36, 0, 0, time.UTC))
	want := "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20150830/us-east-1/service/aws4_request, SignedHeaders=host;x-amz-date, Signature=5fa00fa31553b73ebf1942676e86291e8372ff2a2260956d9b8aae1d763fbf31"
	if got := req.Header.Get("Authorization"); got != want {
		t.Fatalf("got  %s\nwant %s", got, want)
	}
}

func TestURLs(t *testing.T) {
	c, err := New(Config{Endpoint: "https://s3.example.com", Bucket: "b", AccessKey: "a", SecretKey: "s", PathStyle: true})
	if err != nil {
		t.Fatal(err)
	}
	if u := c.objectURL("backups/x y.sambak", nil); u.String() != "https://s3.example.com/b/backups/x%20y.sambak" {
		t.Fatalf("path style: %s", u)
	}
	c.cfg.PathStyle = false
	if u := c.objectURL("", map[string][]string{"prefix": {"backups/"}, "list-type": {"2"}}); u.String() != "https://b.s3.example.com/?list-type=2&prefix=backups%2F" {
		t.Fatalf("virtual host: %s", u)
	}
	if _, err := New(Config{Endpoint: "ftp://x", Bucket: "b", AccessKey: "a", SecretKey: "s"}); err == nil {
		t.Fatal("bad endpoint accepted")
	}
}

// SAM_TEST_S3=http://host:9000 (bucket sam-test, minioadmin/minioadmin) runs against a real S3 server (test/integration.sh).
func TestS3Integration(t *testing.T) {
	ep := os.Getenv("SAM_TEST_S3")
	if ep == "" {
		t.Skip("SAM_TEST_S3 not set")
	}
	c, err := New(Config{Endpoint: ep, Bucket: "sam-test", AccessKey: "minioadmin", SecretKey: "minioadmin", PathStyle: true})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	for _, k := range []string{"backups/a 1.sambak", "backups/b.sambak", "keys/k.pem"} {
		if err := c.Put(ctx, k, []byte("data "+k), "application/octet-stream"); err != nil {
			t.Fatal(err)
		}
	}
	objs, err := c.List(ctx, "backups/")
	if err != nil || len(objs) != 2 || objs[0].Key != "backups/a 1.sambak" {
		t.Fatalf("list: %v %+v", err, objs)
	}
	if err := c.Delete(ctx, "backups/a 1.sambak"); err != nil {
		t.Fatal(err)
	}
	objs, _ = c.List(ctx, "backups/")
	if len(objs) != 1 {
		t.Fatalf("after delete: %+v", objs)
	}
	bad, _ := New(Config{Endpoint: ep, Bucket: "sam-test", AccessKey: "minioadmin", SecretKey: "wrong", PathStyle: true})
	if err := bad.Put(ctx, "keys/x", []byte("x"), ""); err == nil || !strings.Contains(err.Error(), "SignatureDoesNotMatch") {
		t.Fatalf("wrong secret: %v", err)
	}
}

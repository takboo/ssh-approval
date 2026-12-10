package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeFixtureFile(t *testing.T, root, rel, content string) {
	t.Helper()
	full := filepath.Join(root, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
		t.Fatalf("mkdir %s: %v", rel, err)
	}
	if err := os.WriteFile(full, []byte(content), 0o644); err != nil {
		t.Fatalf("write %s: %v", rel, err)
	}
}

func TestCheckDocsValidFixture(t *testing.T) {
	root := t.TempDir()
	writeFixtureFile(t, root, "README.md", "# 根文档\n\n见 [文档导航](docs/README.md#l1-现行文档) 与 [模块](internal/demo/README.md)。\n\n```markdown\n[ignore-code-fence](missing.md#bad)\n```\n\n`[ignore-inline](also-missing.md)`\n<!-- [ignore-comment](comment-missing.md) -->\n")
	writeFixtureFile(t, root, "docs/README.md", "# 文档导航\n\n## L1 现行文档\n\n- [探索 RFC](design/rfc-sample.md)\n")
	writeFixtureFile(t, root, "docs/design/rfc-sample.md", "# RFC: Sample\n\n> **状态**：`EXPLORATORY / UNVERIFIED`\n> **退场条件**：验证完成后删除。\n")
	writeFixtureFile(t, root, "internal/demo/README.md", "# internal/demo\n\n模块说明。\n")

	res, err := checkDocs(root, defaultConfig())
	if err != nil {
		t.Fatalf("checkDocs error: %v", err)
	}
	if len(res.failures) != 0 {
		t.Fatalf("expected 0 failures, got: %v", res.failures)
	}
	if res.documents != 4 {
		t.Fatalf("expected 4 documents, got %d", res.documents)
	}
	if res.anchors != 1 {
		t.Fatalf("expected 1 anchor checked, got %d", res.anchors)
	}
}

func TestCheckDocsLimitsRootAgentInstructionsByBytes(t *testing.T) {
	root := t.TempDir()
	instructions := strings.Repeat("甲", 341) + "\n" // 1024 bytes, including the newline.
	writeFixtureFile(t, root, "AGENTS.md", instructions)
	writeFixtureFile(t, root, "docs/AGENTS.md", instructions+"\n")
	res, err := checkDocs(root, defaultConfig())
	if err != nil || len(res.failures) != 0 {
		t.Fatalf("1024-byte root AGENTS.md rejected: failures=%v err=%v", res.failures, err)
	}

	writeFixtureFile(t, root, "AGENTS.md", instructions+"\n")
	res, err = checkDocs(root, defaultConfig())
	if err != nil {
		t.Fatal(err)
	}
	const want = "AGENTS.md: 1025 bytes exceeds 1024 bytes; move on-demand guidance to docs/workflow.md"
	if len(res.failures) != 1 || res.failures[0] != want {
		t.Fatalf("want one root AGENTS.md size diagnostic %q, got %v", want, res.failures)
	}
}

func TestCheckDocsCatchesBrokenLinksAnchorsReadmesAndOrphanRFC(t *testing.T) {
	root := t.TempDir()
	writeFixtureFile(t, root, "README.md", "# Root\n\n- [dead](docs/missing.md)\n- [bad-anchor](docs/README.md#no-such-heading)\n- [escape](../outside.md)\n")
	writeFixtureFile(t, root, "docs/README.md", "# Index\n")
	writeFixtureFile(t, root, "docs/design/rfc-orphan.md", "# RFC: Orphan\n\nMissing banner and retirement.\n")
	if err := os.MkdirAll(filepath.Join(root, "internal", "undocumented"), 0o755); err != nil {
		t.Fatalf("mkdir internal/undocumented: %v", err)
	}
	writeFixtureFile(t, root, "internal/empty/README.md", "   \n")

	res, err := checkDocs(root, defaultConfig())
	if err != nil {
		t.Fatalf("checkDocs error: %v", err)
	}

	joined := strings.Join(res.failures, "\n")
	expectedSubstrings := []string{
		"README.md: missing or external link docs/missing.md",
		"README.md: missing heading anchor docs/README.md#no-such-heading",
		"README.md: missing or external link ../outside.md",
		"internal/undocumented/README.md: missing EGM README.md",
		"internal/empty/README.md: empty README.md",
		"docs/design/rfc-orphan.md: missing EXPLORATORY / UNVERIFIED banner",
		"docs/design/rfc-orphan.md: missing RFC retirement rule",
		"docs/design/rfc-orphan.md: orphan RFC not indexed in docs/README.md",
	}
	for _, want := range expectedSubstrings {
		if !strings.Contains(joined, want) {
			t.Errorf("expected failure containing %q, got:\n%s", want, joined)
		}
	}
}

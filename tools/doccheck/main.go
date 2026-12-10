// Command doccheck verifies EGM documentation invariants: local links,
// heading anchors, the root AGENTS.md size, module READMEs, and L3 RFC hygiene.
package main

import (
	"fmt"
	"io/fs"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"unicode"
)

const maxAgentInstructionsBytes = 1024

type rfcConfig struct {
	enabled         bool
	dir             string
	prefix          string
	bannerPattern   *regexp.Regexp
	retirementRegex *regexp.Regexp
}

type config struct {
	skipDirs            map[string]bool
	readmeRequiredRoots []string
	readmeMaxDepth      int
	docsIndexPath       string
	rfc                 rfcConfig
}

type report struct {
	documents int
	links     int
	anchors   int
	failures  []string
}

func defaultConfig() config {
	return config{
		skipDirs: map[string]bool{
			".git":              true,
			".agents":           true,
			".local":            true,
			"bin":               true,
			"node_modules":      true,
			"dist":              true,
			"artifacts":         true,
			".venv":             true,
			"target":            true,
			"test-results":      true,
			"playwright-report": true,
		},
		readmeRequiredRoots: []string{"internal"},
		readmeMaxDepth:      1,
		docsIndexPath:       "docs/README.md",
		rfc: rfcConfig{
			enabled:         true,
			dir:             "docs/design",
			prefix:          "rfc-",
			bannerPattern:   regexp.MustCompile(`(?m)^>\s*\*\*(?:状态|Status)\*\*[^\n]*EXPLORATORY / UNVERIFIED`),
			retirementRegex: regexp.MustCompile(`(?m)^>\s*\*\*[^*\n]*(?:强制清理|退场条件|Retirement)[^*\n]*\*\*[:：]\s*\S+`),
		},
	}
}

var (
	reFrontmatterDelim  = regexp.MustCompile(`^(?:---|\.\.\.)[ \t]*$`)
	reFrontmatterOpen   = regexp.MustCompile(`^---[ \t]*$`)
	reFrontmatterKey    = regexp.MustCompile(`^[A-Za-z0-9_-]+[ \t]*:`)
	reATXHeadingPrefix  = regexp.MustCompile(`^ {0,3}#{1,6}(?:[ \t]|$)`)
	reATXHeadingCapture = regexp.MustCompile(`^ {0,3}#{1,6}[ \t]+(.+?)[ \t]*$`)
	reTrailingHashes    = regexp.MustCompile(`[ \t]+#+[ \t]*$`)
	reBlockquotePrefix  = regexp.MustCompile(`^ {0,3}>[ \t]?`)
	reListPrefix        = regexp.MustCompile(`^[ \t]*(?:[-+*]|\d+[.)])[ \t]+`)
	reBlankLine         = regexp.MustCompile(`^(?: {0,3}>[ \t]?)*[ \t]*$`)
	reFenceOpenTight    = regexp.MustCompile("^ {0,3}(`{3,}|~{3,})(.*)$")
	reFenceOpenLoose    = regexp.MustCompile("^[ \t]*(`{3,}|~{3,})(.*)$")
	reFenceCloseTight   = regexp.MustCompile("^ {0,3}(`{3,}|~{3,})[ \t]*$")
	reFenceCloseLoose   = regexp.MustCompile("^[ \t]*(`{3,}|~{3,})[ \t]*$")
	reSetextUnderline   = regexp.MustCompile(`^ {0,3}(?:=+|-+)[ \t]*$`)
	reHorizontalRule    = regexp.MustCompile(`^ {0,3}(?:(\*|-|_)[ \t]*){3,}$`)
	reRefDefLine        = regexp.MustCompile(`^ {0,3}\[([^\]]+)\]:[ \t]*(.*)$`)
	reHTMLBlockTag      = regexp.MustCompile(`^ {0,3}</?[a-zA-Z][^>]*>[ \t]*$`)
	reHTMLInlineTag     = regexp.MustCompile(`</?[a-zA-Z][^>]*>`)
	reImageInline       = regexp.MustCompile(`!\[([^\]]*)\]\([^)]*\)`)
	reLinkInline        = regexp.MustCompile(`\[([^\]]+)\]\([^)]*\)`)
	reImageRef          = regexp.MustCompile(`!\[([^\]]*)\]\[[^\]]*\]`)
	reLinkRef           = regexp.MustCompile(`\[([^\]]+)\]\[[^\]]*\]`)
	reEscapedPunct      = regexp.MustCompile(`\\([\\` + "`" + `*_{}\[\]()#+\-.!~|<>])`)
	reWhitespaceRun     = regexp.MustCompile(`[ \t\r\n]+`)
	reTitleSuffix       = regexp.MustCompile(`^(\S+)\s+["'(]`)
	reExternalScheme    = regexp.MustCompile(`(?i)^(?:https?:|mailto:)`)
	reMultilineRefDest  = regexp.MustCompile(`^(?:<[^<>\r\n]+>|\S+)(?:[ \t]+(?:"[^"]*"|'[^']*'|\([^)]*\)))?$`)
	reMultilineRefDeny  = regexp.MustCompile("^(?:#{1,6}(?:[ \t]|$)|>|`{3,}|~{3,})")
)

func main() {
	rootDir := "."
	if len(os.Args) > 2 {
		fmt.Fprintln(os.Stderr, "usage: doccheck [root-dir]")
		os.Exit(2)
	}
	if len(os.Args) == 2 {
		rootDir = os.Args[1]
	}

	res, err := checkDocs(rootDir, defaultConfig())
	if err != nil {
		fmt.Fprintf(os.Stderr, "doccheck failed: %v\n", err)
		os.Exit(1)
	}
	if len(res.failures) > 0 {
		for _, failure := range res.failures {
			fmt.Fprintln(os.Stderr, failure)
		}
		os.Exit(1)
	}
	fmt.Printf("PASS: %d Markdown documents, %d local links, %d heading anchors\n", res.documents, res.links, res.anchors)
}

func checkDocs(rootDir string, cfg config) (report, error) {
	root, err := filepath.Abs(rootDir)
	if err != nil {
		return report{}, err
	}

	var res report
	failureSet := make(map[string]struct{})
	addFailure := func(msg string) {
		failureSet[msg] = struct{}{}
	}
	headingCache := make(map[string]map[string]struct{})

	getHeadingSlugs := func(filePath string) (map[string]struct{}, error) {
		if slugs, ok := headingCache[filePath]; ok {
			return slugs, nil
		}
		raw, err := os.ReadFile(filePath)
		if err != nil {
			return nil, err
		}
		slugs := extractHeadingSlugs(stripNonVisibleMarkdown(string(raw)))
		headingCache[filePath] = slugs
		return slugs, nil
	}

	err = filepath.WalkDir(root, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if path != root && d.IsDir() {
			if cfg.skipDirs[d.Name()] {
				return filepath.SkipDir
			}
			return nil
		}
		if d.IsDir() || !strings.HasSuffix(d.Name(), ".md") {
			return nil
		}

		res.documents++
		relFile := toSlashRel(root, path)
		raw, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		if relFile == "AGENTS.md" && len(raw) > maxAgentInstructionsBytes {
			addFailure(fmt.Sprintf("%s: %d bytes exceeds %d bytes; move on-demand guidance to docs/workflow.md", relFile, len(raw), maxAgentInstructionsBytes))
		}
		markdown := string(raw)
		if d.Name() == "README.md" && strings.TrimSpace(markdown) == "" {
			addFailure(fmt.Sprintf("%s: empty README.md", relFile))
		}

		visible := stripNonVisibleMarkdown(markdown)
		headingCache[path] = extractHeadingSlugs(visible)

		for _, target := range extractMarkdownLinks(visible) {
			if reExternalScheme.MatchString(target) {
				continue
			}
			rawFilePart := target
			rawAnchorPart := ""
			hasAnchor := false
			if idx := strings.IndexByte(target, '#'); idx != -1 {
				rawFilePart = target[:idx]
				rawAnchorPart = target[idx+1:]
				hasAnchor = true
			}

			res.links++
			resolved := path
			targetIsMarkdown := true
			if rawFilePart != "" {
				decodedFile, err := url.PathUnescape(rawFilePart)
				if err != nil {
					addFailure(fmt.Sprintf("%s: malformed link encoding %s", relFile, target))
					continue
				}
				resolved = filepath.Clean(filepath.Join(filepath.Dir(path), filepath.FromSlash(decodedFile)))
				if !isWithinRoot(root, resolved) {
					addFailure(fmt.Sprintf("%s: missing or external link %s", relFile, target))
					continue
				}
				info, err := os.Stat(resolved)
				if err != nil {
					addFailure(fmt.Sprintf("%s: missing or external link %s", relFile, target))
					continue
				}
				targetIsMarkdown = !info.IsDir() && strings.HasSuffix(resolved, ".md")
			}

			if hasAnchor && targetIsMarkdown {
				res.anchors++
				decodedAnchor, err := url.PathUnescape(rawAnchorPart)
				if err != nil {
					addFailure(fmt.Sprintf("%s: malformed anchor encoding %s", relFile, target))
					continue
				}
				normalizedAnchor := strings.ToLower(strings.TrimSpace(decodedAnchor))
				slugs, err := getHeadingSlugs(resolved)
				if err != nil {
					return err
				}
				if normalizedAnchor == "" {
					addFailure(fmt.Sprintf("%s: missing heading anchor %s", relFile, target))
					continue
				}
				if _, ok := slugs[normalizedAnchor]; !ok {
					addFailure(fmt.Sprintf("%s: missing heading anchor %s", relFile, target))
				}
			}
		}
		return nil
	})
	if err != nil {
		return report{}, err
	}

	for _, relRoot := range cfg.readmeRequiredRoots {
		if err := checkRequiredReadmes(root, relRoot, cfg.readmeMaxDepth, cfg.skipDirs, addFailure); err != nil {
			return report{}, err
		}
	}

	if cfg.rfc.enabled {
		if err := checkRFCs(root, cfg, addFailure); err != nil {
			return report{}, err
		}
	}

	res.failures = make([]string, 0, len(failureSet))
	for failure := range failureSet {
		res.failures = append(res.failures, failure)
	}
	slices.Sort(res.failures)
	return res, nil
}

func checkRequiredReadmes(root, relRoot string, maxDepth int, skipDirs map[string]bool, addFailure func(string)) error {
	var recurse func(currentDir string, depth int) error
	recurse = func(currentDir string, depth int) error {
		if depth > maxDepth {
			return nil
		}
		entries, err := os.ReadDir(currentDir)
		if err != nil {
			if os.IsNotExist(err) {
				return nil
			}
			return err
		}
		for _, entry := range entries {
			if !entry.IsDir() || skipDirs[entry.Name()] {
				continue
			}
			subDir := filepath.Join(currentDir, entry.Name())
			readmePath := filepath.Join(subDir, "README.md")
			relReadme := toSlashRel(root, readmePath)
			info, err := os.Stat(readmePath)
			if err != nil || info.IsDir() {
				addFailure(fmt.Sprintf("%s: missing EGM README.md", relReadme))
			} else {
				content, err := os.ReadFile(readmePath)
				if err != nil {
					return err
				}
				if strings.TrimSpace(string(content)) == "" {
					addFailure(fmt.Sprintf("%s: empty README.md", relReadme))
				}
			}
			if depth < maxDepth {
				if err := recurse(subDir, depth+1); err != nil {
					return err
				}
			}
		}
		return nil
	}
	return recurse(filepath.Join(root, filepath.FromSlash(relRoot)), 1)
}

func checkRFCs(root string, cfg config, addFailure func(string)) error {
	rfcDir := filepath.Join(root, filepath.FromSlash(cfg.rfc.dir))
	entries, err := os.ReadDir(rfcDir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	var rfcFiles []string
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		if strings.HasPrefix(entry.Name(), cfg.rfc.prefix) && strings.HasSuffix(entry.Name(), ".md") {
			rfcFiles = append(rfcFiles, entry.Name())
		}
	}
	if len(rfcFiles) == 0 {
		return nil
	}

	docsIndexPath := filepath.Join(root, filepath.FromSlash(cfg.docsIndexPath))
	docsIndexDir := filepath.Dir(docsIndexPath)
	indexedTargets := make(map[string]struct{})
	if rawIndex, err := os.ReadFile(docsIndexPath); err == nil {
		visibleIndex := stripNonVisibleMarkdown(string(rawIndex))
		for _, target := range extractMarkdownLinks(visibleIndex) {
			if reExternalScheme.MatchString(target) || strings.HasPrefix(target, "#") {
				continue
			}
			filePart := target
			if idx := strings.IndexByte(target, '#'); idx != -1 {
				filePart = target[:idx]
			}
			decoded, err := url.PathUnescape(filePart)
			if err != nil {
				continue
			}
			resolved := filepath.Clean(filepath.Join(docsIndexDir, filepath.FromSlash(decoded)))
			indexedTargets[resolved] = struct{}{}
		}
	}

	for _, name := range rfcFiles {
		fullPath := filepath.Join(rfcDir, name)
		rel := toSlashRel(root, fullPath)
		raw, err := os.ReadFile(fullPath)
		if err != nil {
			return err
		}
		visible := stripNonVisibleMarkdown(string(raw))
		if !cfg.rfc.bannerPattern.MatchString(visible) {
			addFailure(fmt.Sprintf("%s: missing EXPLORATORY / UNVERIFIED banner", rel))
		}
		if !cfg.rfc.retirementRegex.MatchString(visible) {
			addFailure(fmt.Sprintf("%s: missing RFC retirement rule", rel))
		}
		if _, ok := indexedTargets[fullPath]; !ok {
			addFailure(fmt.Sprintf("%s: orphan RFC not indexed in %s", rel, cfg.docsIndexPath))
		}
	}
	return nil
}

func isWithinRoot(root, candidate string) bool {
	rel, err := filepath.Rel(root, candidate)
	if err != nil {
		return false
	}
	return rel == "." || (rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)))
}

func toSlashRel(root, target string) string {
	rel, err := filepath.Rel(root, target)
	if err != nil {
		return filepath.ToSlash(target)
	}
	return filepath.ToSlash(rel)
}

func stripLeadingFrontmatter(lines []string) []string {
	if len(lines) < 3 || !reFrontmatterOpen.MatchString(lines[0]) {
		return lines
	}
	hasYAMLKey := false
	for i := 1; i < len(lines); i++ {
		if reFrontmatterDelim.MatchString(lines[i]) {
			if hasYAMLKey {
				return lines[i+1:]
			}
			return lines
		}
		if reATXHeadingPrefix.MatchString(lines[i]) {
			return lines
		}
		if reFrontmatterKey.MatchString(lines[i]) {
			hasYAMLKey = true
		}
	}
	return lines
}

func stripBlockquotePrefix(line string, maxDepth int) (int, string) {
	rest := line
	depth := 0
	for depth < maxDepth {
		loc := reBlockquotePrefix.FindStringIndex(rest)
		if loc == nil {
			break
		}
		depth++
		rest = rest[loc[1]:]
	}
	return depth, rest
}

func indentWidth(text string) int {
	width := 0
	for i := 0; i < len(text); i++ {
		switch text[i] {
		case ' ':
			width++
		case '\t':
			width += 4 - (width % 4)
		default:
			return width
		}
	}
	return width
}

func stripListPrefix(text string) (bool, int, string) {
	rest := text
	inList := false
	listIndent := 0
	for {
		loc := reListPrefix.FindStringIndex(rest)
		if loc == nil {
			break
		}
		inList = true
		for i := 0; i < loc[1]; i++ {
			if rest[i] == '\t' {
				listIndent += 4 - (listIndent % 4)
			} else {
				listIndent++
			}
		}
		rest = rest[loc[1]:]
	}
	return inList, listIndent, rest
}

type fenceOpener struct {
	char       byte
	length     int
	quoteDepth int
	inList     bool
	listIndent int
}

func detectFenceOpener(line string, activeListIndent, activeListQuoteDepth int) *fenceOpener {
	depth, rest := stripBlockquotePrefix(line, 1<<30)
	inList, listIndent, afterList := stripListPrefix(rest)
	if inList {
		m := reFenceOpenLoose.FindStringSubmatch(afterList)
		if m == nil {
			return nil
		}
		if m[1][0] == '`' && strings.Contains(m[2], "`") {
			return nil
		}
		return &fenceOpener{
			char:       m[1][0],
			length:     len(m[1]),
			quoteDepth: depth,
			inList:     true,
			listIndent: listIndent,
		}
	}

	lineIndent := indentWidth(rest)
	continuesList := activeListIndent > 0 &&
		depth == activeListQuoteDepth &&
		lineIndent >= activeListIndent &&
		lineIndent <= activeListIndent+3
	re := reFenceOpenTight
	if continuesList {
		re = reFenceOpenLoose
	}
	m := re.FindStringSubmatch(rest)
	if m == nil {
		return nil
	}
	if m[1][0] == '`' && strings.Contains(m[2], "`") {
		return nil
	}
	openedIndent := 0
	if continuesList {
		openedIndent = activeListIndent
	}
	return &fenceOpener{
		char:       m[1][0],
		length:     len(m[1]),
		quoteDepth: depth,
		inList:     continuesList,
		listIndent: openedIndent,
	}
}

func isHeadingOrListRest(rest string) bool {
	return reATXHeadingPrefix.MatchString(rest) || reListPrefix.MatchString(rest)
}

func hasClosingBackticksInBlock(lines []string, startLine, startCol, ticks, quoteDepth int) bool {
	for li := startLine; li < len(lines); li++ {
		line := lines[li]
		i := 0
		if li == startLine {
			i = startCol
		} else {
			if reBlankLine.MatchString(line) || detectFenceOpener(line, 0, 0) != nil {
				return false
			}
			depth, rest := stripBlockquotePrefix(line, 1<<30)
			if depth != quoteDepth || isHeadingOrListRest(rest) {
				return false
			}
		}
		for i < len(line) {
			if line[i] == '`' {
				run := 1
				for i+run < len(line) && line[i+run] == '`' {
					run++
				}
				if run == ticks {
					return true
				}
				i += run
			} else {
				i++
			}
		}
	}
	return false
}

func stripNonVisibleMarkdown(markdown string) string {
	normalized := strings.ReplaceAll(markdown, "\r\n", "\n")
	normalized = strings.ReplaceAll(normalized, "\r", "\n")
	lines := stripLeadingFrontmatter(strings.Split(normalized, "\n"))
	visibleLines := make([]string, 0, len(lines))

	var (
		fenceChar            byte
		fenceLen             int
		fenceQuoteDepth      int
		fenceInList          bool
		fenceListIndent      int
		activeListIndent     int
		activeListQuoteDepth int
		inHTMLComment        bool
		openTicks            int
		inlineQuoteDepth     int
	)

	for lineIdx, line := range lines {
		if fenceChar != 0 {
			depth, rest := stripBlockquotePrefix(line, fenceQuoteDepth)
			exitedQuote := fenceQuoteDepth > 0 && depth < fenceQuoteDepth
			exitedList := fenceInList && !reBlankLine.MatchString(line) && indentWidth(rest) < fenceListIndent
			if exitedQuote || exitedList {
				fenceChar = 0
				fenceLen = 0
				fenceQuoteDepth = 0
				fenceInList = false
				fenceListIndent = 0
				activeListIndent = 0
			} else {
				closeRe := reFenceCloseTight
				if fenceInList {
					closeRe = reFenceCloseLoose
				}
				closeMatch := closeRe.FindStringSubmatch(rest)
				closeIndentOK := !fenceInList || indentWidth(rest) <= fenceListIndent+3
				if closeMatch != nil && closeIndentOK && closeMatch[1][0] == fenceChar && len(closeMatch[1]) >= fenceLen {
					fenceChar = 0
					fenceLen = 0
					fenceQuoteDepth = 0
					fenceInList = false
					fenceListIndent = 0
				}
				visibleLines = append(visibleLines, "")
				continue
			}
		}

		if !inHTMLComment {
			if opener := detectFenceOpener(line, activeListIndent, activeListQuoteDepth); opener != nil {
				fenceChar = opener.char
				fenceLen = opener.length
				fenceQuoteDepth = opener.quoteDepth
				fenceInList = opener.inList
				fenceListIndent = opener.listIndent
				if opener.inList {
					activeListIndent = opener.listIndent
				} else {
					activeListIndent = 0
				}
				activeListQuoteDepth = opener.quoteDepth
				openTicks = 0
				visibleLines = append(visibleLines, "")
				continue
			}
		}

		depth, rest := stripBlockquotePrefix(line, 1<<30)
		if !inHTMLComment {
			inList, listIndent, _ := stripListPrefix(rest)
			if inList {
				activeListIndent = listIndent
				activeListQuoteDepth = depth
			} else if !reBlankLine.MatchString(line) && (depth != activeListQuoteDepth || indentWidth(rest) < activeListIndent) {
				activeListIndent = 0
			}
		}
		if openTicks > 0 && (reBlankLine.MatchString(line) || depth != inlineQuoteDepth || isHeadingOrListRest(rest)) {
			openTicks = 0
		}

		var out strings.Builder
		for i := 0; i < len(line); {
			if inHTMLComment {
				endIdx := strings.Index(line[i:], "-->")
				if endIdx == -1 {
					break
				}
				inHTMLComment = false
				i += endIdx + 3
				continue
			}
			if openTicks > 0 {
				if line[i] == '`' {
					run := 1
					for i+run < len(line) && line[i+run] == '`' {
						run++
					}
					out.WriteString(line[i : i+run])
					i += run
					if run == openTicks {
						openTicks = 0
					}
					continue
				}
				out.WriteByte(line[i])
				i++
				continue
			}
			if line[i] == '`' {
				run := 1
				for i+run < len(line) && line[i+run] == '`' {
					run++
				}
				out.WriteString(line[i : i+run])
				i += run
				if hasClosingBackticksInBlock(lines, lineIdx, i, run, depth) {
					openTicks = run
					inlineQuoteDepth = depth
				}
				continue
			}
			if strings.HasPrefix(line[i:], "<!--") {
				endIdx := strings.Index(line[i+4:], "-->")
				if endIdx == -1 {
					inHTMLComment = true
					break
				}
				i += 4 + endIdx + 3
				continue
			}
			out.WriteByte(line[i])
			i++
		}
		if reATXHeadingPrefix.MatchString(rest) {
			openTicks = 0
		}
		visibleLines = append(visibleLines, out.String())
	}

	return strings.Join(visibleLines, "\n")
}

func readInlineCodeSpan(text string, start int) (int, string, bool) {
	ticks := 1
	for start+ticks < len(text) && text[start+ticks] == '`' {
		ticks++
	}
	i := start + ticks
	for i < len(text) {
		if text[i] == '`' {
			run := 1
			for i+run < len(text) && text[i+run] == '`' {
				run++
			}
			if run == ticks {
				code := text[start+ticks : i]
				if len(code) >= 2 && strings.HasPrefix(code, " ") && strings.HasSuffix(code, " ") && strings.Trim(code, " ") != "" {
					code = code[1 : len(code)-1]
				}
				return i + ticks, code, true
			}
			i += run
		} else {
			i++
		}
	}
	return start + ticks, "", false
}

func replaceInlineCodeSpans(text string, replacer func(string) string) string {
	var out strings.Builder
	for i := 0; i < len(text); {
		if text[i] == '`' {
			end, code, ok := readInlineCodeSpan(text, i)
			if !ok {
				out.WriteString(text[i:end])
			} else {
				out.WriteString(replacer(code))
			}
			i = end
			continue
		}
		out.WriteByte(text[i])
		i++
	}
	return out.String()
}

func maskInlineCodeSpans(text string) string {
	lines := strings.Split(text, "\n")
	var out []string
	var block []string
	blockDepth := 0

	flushBlock := func() {
		if len(block) == 0 {
			return
		}
		masked := replaceInlineCodeSpans(strings.Join(block, "\n"), func(code string) string {
			var b strings.Builder
			for i := 0; i < len(code); i++ {
				switch code[i] {
				case '[', ']', '(', ')', ':', '\r', '\n':
					b.WriteByte('_')
				default:
					b.WriteByte(code[i])
				}
			}
			if b.Len() == 0 {
				return "CODE"
			}
			return b.String()
		})
		out = append(out, masked)
		block = block[:0]
	}

	for _, line := range lines {
		if reBlankLine.MatchString(line) {
			flushBlock()
			out = append(out, line)
			continue
		}
		depth, rest := stripBlockquotePrefix(line, 1<<30)
		if reATXHeadingPrefix.MatchString(rest) {
			flushBlock()
			block = append(block, line)
			blockDepth = depth
			flushBlock()
			continue
		}
		if len(block) > 0 && (depth != blockDepth || reListPrefix.MatchString(rest)) {
			flushBlock()
		}
		if len(block) == 0 {
			blockDepth = depth
		}
		block = append(block, line)
	}
	flushBlock()
	return strings.Join(out, "\n")
}

func slugifyHeading(rawHeading string) string {
	trimmed := strings.TrimSpace(reTrailingHashes.ReplaceAllString(strings.TrimSpace(rawHeading), ""))
	var codeSpans []string
	protected := replaceInlineCodeSpans(trimmed, func(code string) string {
		token := fmt.Sprintf("\uE000%d\uE001", len(codeSpans))
		codeSpans = append(codeSpans, code)
		return token
	})

	plain := reImageInline.ReplaceAllString(protected, "$1")
	plain = reLinkInline.ReplaceAllString(plain, "$1")
	plain = reImageRef.ReplaceAllString(plain, "$1")
	plain = reLinkRef.ReplaceAllString(plain, "$1")
	plain = reHTMLInlineTag.ReplaceAllString(plain, "")
	plain = reEscapedPunct.ReplaceAllString(plain, "$1")
	for idx, code := range codeSpans {
		plain = strings.ReplaceAll(plain, fmt.Sprintf("\uE000%d\uE001", idx), code)
	}

	var b strings.Builder
	for _, r := range strings.ToLower(strings.TrimSpace(plain)) {
		switch {
		case r == ' ':
			b.WriteByte('-')
		case r == '_' || r == '-' || unicode.IsLetter(r) || unicode.IsMark(r) || unicode.IsDigit(r):
			b.WriteRune(r)
		}
	}
	return b.String()
}

func isSetextContentLine(line string) bool {
	if strings.TrimSpace(line) == "" {
		return false
	}
	if strings.HasPrefix(line, "    ") || strings.HasPrefix(line, "\t") {
		return false
	}
	if reATXHeadingPrefix.MatchString(line) || reBlockquotePrefix.MatchString(line) || strings.HasPrefix(strings.TrimLeft(line, " "), "|") {
		return false
	}
	if reListPrefix.MatchString(line) || reHorizontalRule.MatchString(line) || reRefDefLine.MatchString(line) || reHTMLBlockTag.MatchString(line) {
		return false
	}
	return true
}

func extractHeadingSlugs(visibleMarkdown string) map[string]struct{} {
	slugs := make(map[string]struct{})
	counts := make(map[string]int)
	var paragraphLines []string
	paragraphQuoteDepth := 0

	addHeading := func(raw string) {
		base := slugifyHeading(raw)
		if base == "" {
			return
		}
		candidate := base
		suffix := counts[base]
		for {
			if _, exists := slugs[candidate]; !exists {
				break
			}
			suffix++
			candidate = fmt.Sprintf("%s-%d", base, suffix)
		}
		counts[base] = suffix
		slugs[candidate] = struct{}{}
	}

	for _, line := range strings.Split(visibleMarkdown, "\n") {
		depth, rest := stripBlockquotePrefix(line, 1<<30)
		if m := reATXHeadingCapture.FindStringSubmatch(rest); m != nil {
			paragraphLines = paragraphLines[:0]
			addHeading(m[1])
			continue
		}
		if len(paragraphLines) > 0 && depth == paragraphQuoteDepth && reSetextUnderline.MatchString(rest) {
			addHeading(strings.Join(paragraphLines, " "))
			paragraphLines = paragraphLines[:0]
			continue
		}
		if isSetextContentLine(rest) {
			if len(paragraphLines) > 0 && depth != paragraphQuoteDepth {
				paragraphLines = paragraphLines[:0]
			}
			paragraphQuoteDepth = depth
			paragraphLines = append(paragraphLines, strings.TrimSpace(rest))
		} else {
			paragraphLines = paragraphLines[:0]
		}
	}
	return slugs
}

func parseLinkTarget(raw string) string {
	target := strings.TrimSpace(raw)
	if strings.HasPrefix(target, "<") {
		if closeIdx := strings.IndexByte(target, '>'); closeIdx != -1 {
			target = target[1:closeIdx]
		}
	} else if m := reTitleSuffix.FindStringSubmatch(target); m != nil {
		target = m[1]
	}
	return target
}

func normalizeRefLabel(label string) string {
	return strings.ToLower(reWhitespaceRun.ReplaceAllString(strings.TrimSpace(label), " "))
}

func isMultilineRefDestination(trimmed string) bool {
	if trimmed == "" || reListPrefix.MatchString(trimmed) || reMultilineRefDeny.MatchString(trimmed) {
		return false
	}
	return reMultilineRefDest.MatchString(trimmed)
}

func readInlineDestination(body string, openParenIdx int) (string, int, bool) {
	i := openParenIdx + 1
	for i < len(body) && (body[i] == ' ' || body[i] == '\t') {
		i++
	}
	if i >= len(body) {
		return "", 0, false
	}

	destEnd := i
	if body[i] == '<' {
		closeAngle := strings.IndexByte(body[i+1:], '>')
		if closeAngle == -1 {
			return "", 0, false
		}
		destEnd = i + 1 + closeAngle + 1
	} else {
		parenDepth := 0
		j := i
		for j < len(body) {
			if body[j] == '\\' {
				j += 2
				continue
			}
			if body[j] == ' ' || body[j] == '\t' || body[j] == '\n' {
				break
			}
			if body[j] == '(' {
				parenDepth++
			} else if body[j] == ')' {
				if parenDepth == 0 {
					break
				}
				parenDepth--
			}
			j++
		}
		if parenDepth != 0 {
			return "", 0, false
		}
		destEnd = j
	}

	j := destEnd
	for j < len(body) && (body[j] == ' ' || body[j] == '\t' || body[j] == '\n') {
		j++
	}
	if j < len(body) && (body[j] == '"' || body[j] == '\'') {
		quote := body[j]
		j++
		for j < len(body) && body[j] != quote {
			if body[j] == '\\' {
				j += 2
			} else {
				j++
			}
		}
		if j >= len(body) {
			return "", 0, false
		}
		j++
		for j < len(body) && (body[j] == ' ' || body[j] == '\t' || body[j] == '\n') {
			j++
		}
	} else if j < len(body) && body[j] == '(' {
		titleDepth := 1
		j++
		for j < len(body) && titleDepth > 0 {
			if body[j] == '\\' {
				j += 2
				continue
			}
			if body[j] == '(' {
				titleDepth++
			} else if body[j] == ')' {
				titleDepth--
			}
			j++
		}
		if titleDepth != 0 {
			return "", 0, false
		}
		for j < len(body) && (body[j] == ' ' || body[j] == '\t' || body[j] == '\n') {
			j++
		}
	}

	if j >= len(body) || body[j] != ')' {
		return "", 0, false
	}
	return body[i:destEnd], j + 1, true
}

func extractMarkdownLinks(visibleMarkdown string) []string {
	masked := maskInlineCodeSpans(visibleMarkdown)
	lines := strings.Split(masked, "\n")
	refDefs := make(map[string]string)
	var bodyLines []string

	for i := 0; i < len(lines); i++ {
		line := lines[i]
		defDepth, defRest := stripBlockquotePrefix(line, 1<<30)
		if m := reRefDefLine.FindStringSubmatch(defRest); m != nil {
			label := normalizeRefLabel(m[1])
			rawDest := strings.TrimSpace(m[2])
			if rawDest == "" && i+1 < len(lines) {
				nextDepth, nextRest := stripBlockquotePrefix(lines[i+1], 1<<30)
				trimmedNext := strings.TrimSpace(nextRest)
				if nextDepth == defDepth && isMultilineRefDestination(trimmedNext) {
					rawDest = trimmedNext
					i++
				}
			}
			target := parseLinkTarget(rawDest)
			if label != "" && target != "" {
				if _, exists := refDefs[label]; !exists {
					refDefs[label] = target
				}
			}
			if rawDest != "" {
				continue
			}
		}
		bodyLines = append(bodyLines, line)
	}

	body := strings.Join(bodyLines, "\n")
	var targets []string
	for pos := 0; pos < len(body); {
		relOpen := strings.IndexByte(body[pos:], '[')
		if relOpen == -1 {
			break
		}
		openBracket := pos + relOpen
		relClose := strings.IndexByte(body[openBracket+1:], ']')
		if relClose == -1 {
			break
		}
		closeBracket := openBracket + 1 + relClose
		linkText := body[openBracket+1 : closeBracket]
		if closeBracket+1 < len(body) && body[closeBracket+1] == '(' {
			raw, end, ok := readInlineDestination(body, closeBracket+1)
			if ok {
				if target := parseLinkTarget(raw); target != "" {
					targets = append(targets, target)
				}
				pos = end
				continue
			}
		} else if closeBracket+1 < len(body) && body[closeBracket+1] == '[' {
			if relCloseRef := strings.IndexByte(body[closeBracket+2:], ']'); relCloseRef != -1 {
				closeRef := closeBracket + 2 + relCloseRef
				refLabel := body[closeBracket+2 : closeRef]
				if refLabel == "" {
					refLabel = linkText
				}
				if target, ok := refDefs[normalizeRefLabel(refLabel)]; ok {
					targets = append(targets, target)
				}
				pos = closeRef + 1
				continue
			}
		} else if target, ok := refDefs[normalizeRefLabel(linkText)]; ok {
			targets = append(targets, target)
		}
		pos = closeBracket + 1
	}

	return targets
}

package attack

import (
	"bufio"
	"context"
	"fmt"
	"os"
	"strings"
	"time"
	"unicode/utf8"
)

const (
	maxWordgenBaseTokens = 2000
	maxWordgenCandidates = 3000000
	wordgenNumericSuffix = 1000
	wordgenMinLength     = 8
	wordgenMaxLength     = 63
)

var wordgenSpecialSuffixes = []string{
	"!", "@", "#", "1234", "12345", "123456", "8888", "5201314", "000",
}

var (
	leetReplacer           = strings.NewReplacer("a", "@", "e", "3", "i", "1", "o", "0", "s", "$")
	leetKeepVowelsReplacer = strings.NewReplacer("a", "@", "i", "1", "o", "0")
)

// GenerateExpandedWordlist builds a rule-based dictionary from base tokens:
// case variants, leet substitutions, numeric suffixes (0..999), years
// (1990..2026) and common special suffixes. With the built-in dictionary of
// 370 words this yields >1M WPA passphrase candidates, satisfying the legacy
// "不少于 100 万弱密码" requirement without bundling a huge dictionary file.
// It returns the number of candidates written (deduplicated base tokens).
func GenerateExpandedWordlist(ctx context.Context, basePath, outPath string, maxCandidates int) (int, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if maxCandidates <= 0 || maxCandidates > maxWordgenCandidates {
		maxCandidates = maxWordgenCandidates
	}
	bases, err := readBaseTokens(basePath, maxWordgenBaseTokens)
	if err != nil {
		return 0, err
	}
	if len(bases) == 0 {
		return 0, fmt.Errorf("wordlist %s contains no usable base words", basePath)
	}
	tmp := outPath + ".tmp"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return 0, fmt.Errorf("create expanded wordlist: %w", err)
	}
	w := bufio.NewWriterSize(f, 1<<20)
	count := 0
	var cancelErr error
	emit := func(cand string) bool {
		if cancelErr == nil && count&0xfff == 0 {
			if err := ctx.Err(); err != nil {
				cancelErr = err
				return false
			}
		}
		if len(cand) < wordgenMinLength || len(cand) > wordgenMaxLength {
			return true
		}
		if _, err := w.WriteString(cand + "\n"); err != nil {
			return false
		}
		count++
		return count < maxCandidates
	}
	// locality: keep a small per-base map to skip duplicate variants (e.g.
	// all-lowercase words produce the same lower/title/leet set).
	for _, base := range bases {
		if err := ctx.Err(); err != nil {
			cancelErr = err
			break
		}
		variants := wordVariants(base)
		for _, v := range variants {
			if !emit(v) {
				goto done
			}
			for n := 0; n < wordgenNumericSuffix; n++ {
				if !emit(fmt.Sprintf("%s%d", v, n)) {
					goto done
				}
			}
			for year := 1990; year <= max(2026, time.Now().Year()); year++ {
				if !emit(fmt.Sprintf("%s%d", v, year)) {
					goto done
				}
			}
			for _, suf := range wordgenSpecialSuffixes {
				if !emit(v + suf) {
					goto done
				}
			}
		}
	}
done:
	if cancelErr != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return 0, cancelErr
	}
	if err := w.Flush(); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return 0, fmt.Errorf("flush expanded wordlist: %w", err)
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmp)
		return 0, fmt.Errorf("close expanded wordlist: %w", err)
	}
	if err := os.Rename(tmp, outPath); err != nil {
		_ = os.Remove(tmp)
		return 0, fmt.Errorf("finalize expanded wordlist: %w", err)
	}
	return count, nil
}

func readBaseTokens(path string, limit int) ([]string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("open base wordlist: %w", err)
	}
	defer f.Close()
	seen := map[string]bool{}
	out := make([]string, 0, limit)
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 64*1024), 1<<20)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if len(line) > 128 {
			line = line[:128]
		}
		if seen[line] {
			continue
		}
		seen[line] = true
		out = append(out, line)
		if len(out) >= limit {
			break
		}
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("read base wordlist: %w", err)
	}
	return out, nil
}

func wordVariants(w string) []string {
	out := make([]string, 0, 5)
	seen := map[string]bool{}
	add := func(s string) {
		if s == "" || seen[s] {
			return
		}
		seen[s] = true
		out = append(out, s)
	}
	lower := strings.ToLower(w)
	add(w)
	add(lower)
	add(strings.ToUpper(lower))
	if lower != "" {
		r, size := utf8.DecodeRuneInString(lower)
		add(strings.ToUpper(string(r)) + lower[size:])
	}
	add(leetSpeak(lower))
	add(leetSpeakKeepVowels(lower))
	return out
}

func leetSpeak(s string) string {
	return leetReplacer.Replace(s)
}

func leetSpeakKeepVowels(s string) string {
	return leetKeepVowelsReplacer.Replace(s)
}

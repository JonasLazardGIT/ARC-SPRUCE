package cli

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"unicode"
	"unicode/utf8"

	"arc-spruce.invalid/artifact/internal/paperinfo"
)

const envelopeSchema = "spruce.cli"

const (
	maxTextLineRunes = 96
	maxErrorRunes    = 160
	maxPathRunes     = 68
)

type outputOptions struct {
	Format string
}

type response struct {
	Command string
	Data    any
	Report  string
	Lines   []string
	Help    string
}

type envelope struct {
	Schema  string               `json:"schema"`
	Command string               `json:"command"`
	Status  string               `json:"status"`
	Paper   *paperinfo.Reference `json:"paper,omitempty"`
	Data    any                  `json:"data,omitempty"`
	Report  string               `json:"report,omitempty"`
	Error   *errorBody           `json:"error,omitempty"`
}

type errorBody struct {
	Message string `json:"message"`
	Hint    string `json:"hint,omitempty"`
}

type renderer struct {
	out, err io.Writer
	tty      bool
}

func newRenderer(out, err io.Writer, tty bool) renderer {
	return renderer{out: out, err: err, tty: tty}
}

func (r renderer) success(result response, options outputOptions) error {
	if result.Help != "" {
		_, err := fmt.Fprintln(r.out, result.Help)
		return err
	}
	if options.Format == "json" {
		data, err := publicJSONValue(result.Data)
		if err != nil {
			return err
		}
		return encodeJSON(r.out, envelope{
			Schema: envelopeSchema, Command: result.Command, Status: "pass",
			Paper: paperReference(result.Command), Data: data, Report: publicJSONPath(result.Report),
		})
	}
	for _, line := range result.Lines {
		line = boundedTextLine(line, maxTextLineRunes)
		if _, err := fmt.Fprintln(r.out, line); err != nil {
			return err
		}
	}
	return nil
}

func publicJSONValue(value any) (any, error) {
	if value == nil {
		return nil, nil
	}
	raw, err := json.Marshal(value)
	if err != nil {
		return nil, fmt.Errorf("encode JSON data: %w", err)
	}
	var decoded any
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	if err := decoder.Decode(&decoded); err != nil {
		return nil, fmt.Errorf("normalize JSON data: %w", err)
	}
	return sanitizeJSONPaths(decoded), nil
}

func sanitizeJSONPaths(value any) any {
	switch typed := value.(type) {
	case map[string]any:
		for key, child := range typed {
			typed[key] = sanitizeJSONPaths(child)
		}
	case []any:
		for index, child := range typed {
			typed[index] = sanitizeJSONPaths(child)
		}
	case string:
		return publicJSONPath(typed)
	}
	return value
}

func publicJSONPath(value string) string {
	if !filepath.IsAbs(value) {
		return value
	}
	workingDirectory, err := os.Getwd()
	if err == nil {
		relative, relErr := filepath.Rel(workingDirectory, value)
		if relErr == nil && relative != "." && relative != ".." && !strings.HasPrefix(relative, ".."+string(filepath.Separator)) {
			return filepath.ToSlash(relative)
		}
		if relErr == nil && relative == "." {
			return "."
		}
	}
	base := filepath.Base(filepath.Clean(value))
	if base == "." || base == string(filepath.Separator) {
		return "<external>"
	}
	return "<external>/" + base
}

func (r renderer) failure(command string, failure *commandError, options outputOptions) {
	message := compactMessage(failure.Message, maxErrorRunes)
	hint := compactMessage(failure.Hint, maxErrorRunes)
	if options.Format == "json" {
		_ = encodeJSON(r.err, envelope{
			Schema: envelopeSchema, Command: command, Status: "error", Paper: paperReference(command),
			Error: &errorBody{Message: message, Hint: hint},
		})
		return
	}
	fmt.Fprintf(r.err, "error: %s\n", message)
	if hint != "" {
		fmt.Fprintf(r.err, "hint: %s\n", hint)
	}
}

func (r renderer) progress(options outputOptions, message string) {
	if !r.tty || options.Format == "json" {
		return
	}
	fmt.Fprintln(r.err, boundedTextLine(message, maxTextLineRunes))
}

func encodeJSON(writer io.Writer, value any) error {
	encoder := json.NewEncoder(writer)
	encoder.SetEscapeHTML(false)
	return encoder.Encode(value)
}

func humanBytes(value int) string {
	return fmt.Sprintf("%.3f KB", float64(value)/1000)
}

func humanDuration(milliseconds float64) string {
	if milliseconds < 1 {
		return fmt.Sprintf("%.2f ms", milliseconds)
	}
	if milliseconds < 1000 {
		return fmt.Sprintf("%.0f ms", milliseconds)
	}
	return fmt.Sprintf("%.2f s", milliseconds/1000)
}

func displayPath(path string) string {
	path = strings.TrimSpace(path)
	if filepath.IsAbs(path) {
		path = redactedAbsolutePath(path)
	}
	return middleEllipsis(path, maxPathRunes)
}

func boundedTextLine(value string, limit int) string {
	value = strings.Map(func(r rune) rune {
		switch r {
		case '\n', '\r', '\t':
			return ' '
		default:
			if unicode.IsControl(r) {
				return -1
			}
			return r
		}
	}, strings.TrimRight(value, " "))
	return endEllipsis(value, limit)
}

func compactMessage(value string, limit int) string {
	value = boundedTextLine(value, max(limit*2, limit))
	fields := strings.Fields(value)
	for index, field := range fields {
		fields[index] = redactAbsoluteToken(field)
	}
	return endEllipsis(strings.Join(fields, " "), limit)
}

func redactedAbsolutePath(path string) string {
	cleaned := filepath.Clean(path)
	base := filepath.Base(cleaned)
	parent := filepath.Base(filepath.Dir(cleaned))
	if base == string(filepath.Separator) || base == "." {
		return "<absolute>"
	}
	if parent == string(filepath.Separator) || parent == "." || parent == base {
		return filepath.Join("<absolute>", base)
	}
	return filepath.Join("<absolute>", parent, base)
}

func redactAbsoluteToken(value string) string {
	start := strings.IndexRune(value, filepath.Separator)
	if start < 0 {
		return value
	}
	for _, prefix := range value[:start] {
		if prefix != '"' && prefix != '\'' && prefix != '(' && prefix != '[' {
			return value
		}
	}
	path := value[start:]
	if !filepath.IsAbs(path) {
		return value
	}
	return value[:start] + redactedAbsolutePath(path)
}

func endEllipsis(value string, limit int) string {
	if limit < 2 || utf8.RuneCountInString(value) <= limit {
		return value
	}
	runes := []rune(value)
	return string(runes[:limit-1]) + "…"
}

func middleEllipsis(value string, limit int) string {
	if limit < 4 || utf8.RuneCountInString(value) <= limit {
		return value
	}
	runes := []rune(value)
	left := (limit - 1) / 2
	right := limit - 1 - left
	return string(runes[:left]) + "…" + string(runes[len(runes)-right:])
}

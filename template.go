package latte

import (
	"encoding/json"
	"fmt"
	"html/template"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// reloadCheckInterval is how often (at most) template files are checked for changes
// when Config.ReloadTemplates is enabled.
const reloadCheckInterval = 500 * time.Millisecond

// compiledTemplates is an immutable snapshot of the parsed template set.
// A reload builds a new snapshot and swaps it atomically, so requests never
// see a half-parsed set and rendering never takes a lock.
type compiledTemplates struct {
	root   *template.Template
	mtimes map[string]time.Time // file path -> modification time at parse time
	cache  sync.Map             // requested name -> resolved *template.Template
}

// resolve finds a template by exact name, then with ".html" appended, then by base name.
func (c *compiledTemplates) resolve(name string) *template.Template {
	t := c.root.Lookup(name)
	if t == nil && !strings.HasSuffix(name, ".html") {
		t = c.root.Lookup(name + ".html")
	}
	if t == nil {
		base := filepath.Base(name)
		t = c.root.Lookup(base)
		if t == nil && !strings.HasSuffix(base, ".html") {
			t = c.root.Lookup(base + ".html")
		}
	}
	return t
}

// templateEngine parses templates once and, in reload mode, re-parses them only when files change.
type templateEngine struct {
	pattern string
	funcs   template.FuncMap
	reload  bool

	current   atomic.Pointer[compiledTemplates]
	lastCheck atomic.Int64 // unix nanoseconds of the last change check
	compileMu sync.Mutex   // serializes recompiles
}

func newTemplateEngine(pattern string, userFuncs template.FuncMap, reload bool) (*templateEngine, error) {
	funcs := defaultTemplateFuncs()
	for k, v := range userFuncs {
		funcs[k] = v
	}
	eng := &templateEngine{pattern: pattern, funcs: funcs, reload: reload}
	if err := eng.compile(); err != nil {
		return nil, err
	}
	eng.lastCheck.Store(time.Now().UnixNano())
	return eng, nil
}

// defaultTemplateFuncs are the helpers available in every template.
func defaultTemplateFuncs() template.FuncMap {
	return template.FuncMap{
		"upper": strings.ToUpper,
		"lower": strings.ToLower,
		"trim":  strings.TrimSpace,
		// safeHTML marks a string as trusted HTML. Never use it with user input.
		"safeHTML": func(s string) template.HTML {
			return template.HTML(s)
		},
		// json embeds a value as a JavaScript literal, e.g. <script>const d = {{json .Data}}</script>.
		"json": func(v any) template.JS {
			b, err := json.Marshal(v)
			if err != nil {
				return template.JS("null")
			}
			return template.JS(b)
		},
		"now":  time.Now,
		"year": func() int { return time.Now().Year() },
		"formatDate": func(t time.Time, layout string) string {
			return t.Format(layout)
		},
	}
}

// compile parses every file matched by the pattern into a new snapshot.
// Templates are named by their path relative to the pattern's base directory
// (e.g. "index.html", "admin/users.html").
func (e *templateEngine) compile() error {
	files, baseDir, err := resolveTemplateFiles(e.pattern)
	if err != nil {
		return err
	}
	if len(files) == 0 {
		return fmt.Errorf("latte: no template files matched pattern %q", e.pattern)
	}

	root := template.New("").Funcs(e.funcs)
	mtimes := make(map[string]time.Time, len(files))

	for _, f := range files {
		info, err := os.Stat(f)
		if err != nil {
			return fmt.Errorf("latte: stat template %q: %w", f, err)
		}
		raw, err := os.ReadFile(f)
		if err != nil {
			return fmt.Errorf("latte: read template %q: %w", f, err)
		}
		name := filepath.ToSlash(f)
		if baseDir != "" {
			if rel, err := filepath.Rel(baseDir, f); err == nil {
				name = filepath.ToSlash(rel)
			}
		}
		if _, err := root.New(name).Parse(string(raw)); err != nil {
			return fmt.Errorf("latte: parse template %q: %w", name, err)
		}
		mtimes[f] = info.ModTime()
	}

	e.current.Store(&compiledTemplates{root: root, mtimes: mtimes})
	return nil
}

// maybeReload checks for changed files at most once per reloadCheckInterval,
// and only one goroutine performs each check; the others render immediately.
func (e *templateEngine) maybeReload() error {
	now := time.Now().UnixNano()
	last := e.lastCheck.Load()
	if now-last < int64(reloadCheckInterval) {
		return nil
	}
	if !e.lastCheck.CompareAndSwap(last, now) {
		return nil // another goroutine is already checking
	}
	if !e.changed() {
		return nil
	}
	e.compileMu.Lock()
	defer e.compileMu.Unlock()
	return e.compile()
}

// changed reports whether files were added, removed or modified since the last compile.
func (e *templateEngine) changed() bool {
	cur := e.current.Load()
	if cur == nil {
		return true
	}
	files, _, err := resolveTemplateFiles(e.pattern)
	if err != nil {
		return false
	}
	if len(files) != len(cur.mtimes) {
		return true
	}
	for _, f := range files {
		old, ok := cur.mtimes[f]
		if !ok {
			return true
		}
		info, err := os.Stat(f)
		if err != nil || !info.ModTime().Equal(old) {
			return true
		}
	}
	return false
}

// render executes the named template into w.
// If a reload fails (e.g. a syntax error while editing), the error is
// returned and the last good templates stay loaded.
func (e *templateEngine) render(w io.Writer, name string, data any) error {
	if e.reload {
		if err := e.maybeReload(); err != nil {
			return err
		}
	}

	cur := e.current.Load()
	if cur == nil {
		return fmt.Errorf("latte: templates not initialized")
	}

	if t, ok := cur.cache.Load(name); ok {
		return t.(*template.Template).Execute(w, data)
	}
	t := cur.resolve(name)
	if t == nil {
		return fmt.Errorf("latte: template %q not found", name)
	}
	cur.cache.Store(name, t)
	return t.Execute(w, data)
}

// resolveTemplateFiles expands the View pattern. It supports normal globs
// ("views/*.html") and recursive ones ("views/**/*.html").
func resolveTemplateFiles(pattern string) (files []string, baseDir string, err error) {
	clean := filepath.Clean(pattern)

	if idx := strings.Index(clean, "**"); idx != -1 {
		rootDir := strings.TrimRight(clean[:idx], string(filepath.Separator))
		if rootDir == "" {
			rootDir = "."
		}
		suffixPattern := strings.TrimLeft(clean[idx+2:], string(filepath.Separator))
		if suffixPattern == "" {
			suffixPattern = "*"
		}
		err = filepath.WalkDir(rootDir, func(path string, d fs.DirEntry, walkErr error) error {
			if walkErr != nil {
				return walkErr
			}
			if d.IsDir() {
				return nil
			}
			matched, matchErr := filepath.Match(suffixPattern, d.Name())
			if matchErr != nil {
				return matchErr
			}
			if matched {
				files = append(files, path)
			}
			return nil
		})
		return files, rootDir, err
	}

	files, err = filepath.Glob(clean)
	if err != nil {
		return nil, "", err
	}
	return files, filepath.Dir(clean), nil
}

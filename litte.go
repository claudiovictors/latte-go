// Package latte is a small, fast web framework for Go built on top of net/http.
//
// It provides a radix-tree router with path parameters and wildcards, pooled
// request contexts, a middleware chain, route groups, HTML templates, static
// file serving and .env/.toml configuration loading.
//
// A minimal application:
//
//	app := latte.New()
//	app.GET("/hello/:name", func(ctx *latte.Ctx) {
//		_ = ctx.Text("Hello, " + ctx.Param("name"))
//	})
//	log.Fatal(app.Listen(":8080"))
//
// Register all routes and middleware before the server starts. Registering
// routes while requests are being served is not safe.
package latte

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"html/template"
	"log"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

// Map is a convenient alias for map[string]any, commonly used in JSON responses and template data.
type Map = map[string]any

// M is a shorter alias for Map.
type M = map[string]any

// HandlerFunc defines the signature for route handlers and middleware.
type HandlerFunc func(*Ctx)

// MiddlewareFunc is an alias for HandlerFunc for semantic clarity when defining middleware.
type MiddlewareFunc = HandlerFunc

const (
	// defaultMaxBodyBytes is the request body limit used when Config.MaxBodyBytes is not set.
	defaultMaxBodyBytes int64 = 10 << 20 // 10 MB

	// defaultReadHeaderTimeout protects the server against slow-header (Slowloris) clients.
	defaultReadHeaderTimeout = 10 * time.Second

	// maxPooledBufferCap stops unusually large buffers from being kept in the pool forever.
	maxPooledBufferCap = 64 << 10 // 64 KB
)

// Config configures a latte application instance. The zero value is valid.
type Config struct {
	// View specifies the glob pattern for HTML templates (e.g. "views/*.html" or "views/**/*.html").
	View string

	// ViewFuncs registers custom helper functions available inside templates.
	ViewFuncs template.FuncMap

	// ReloadTemplates re-parses templates when their files change on disk.
	// Changes are checked at most twice per second, so it is cheap, but it is
	// meant for development. Leave it false in production.
	ReloadTemplates bool

	// Static specifies the directory to serve static files from (e.g. "public/").
	Static string

	// StaticPrefix sets the URL prefix for Config.Static (defaults to "/").
	StaticPrefix string

	// Env specifies a .env or .toml file path to load at startup (e.g. ".env" or "config.toml").
	Env string

	// Ambient is an alias for Env (supports a configuration file path like "config.toml").
	Ambient string

	// EnvFiles loads multiple .env or .toml files in sequence.
	EnvFiles []string

	// MaxBodyBytes limits the maximum request body size in bytes (defaults to 10 MB).
	// Bodies larger than this make Body/Bind return an *http.MaxBytesError.
	MaxBodyBytes int64

	// ReadTimeout sets the HTTP server read timeout.
	ReadTimeout time.Duration

	// ReadHeaderTimeout sets how long the server waits for request headers (defaults to 10s).
	ReadHeaderTimeout time.Duration

	// WriteTimeout sets the HTTP server write timeout.
	WriteTimeout time.Duration

	// IdleTimeout sets the HTTP server keep-alive idle timeout.
	IdleTimeout time.Duration

	// StrictRouting disables automatic trailing slash normalization when true.
	StrictRouting bool

	// TrustProxyHeaders makes Ctx.IP read X-Forwarded-For and X-Real-IP.
	// Enable it only when the app runs behind a reverse proxy you control
	// (Nginx, Caddy, a load balancer); otherwise clients can fake their IP
	// and bypass IP-based features such as RateLimit.
	TrustProxyHeaders bool

	// DisableBanner suppresses the startup banner printed by Listen.
	DisableBanner bool

	// ErrorHandler handles internal framework errors (such as JSON encoding or template render failures).
	ErrorHandler func(*Ctx, error)

	// NotFoundHandler handles requests that match no route and no static file.
	NotFoundHandler HandlerFunc
}

// App is the core latte web framework application.
type App struct {
	config       Config
	trees        map[string]*radixNode
	routes       []*Route
	staticMounts []staticMount
	templates    *templateEngine
	envStore     *ConfigStore
	ctxPool      sync.Pool
	bufPool      sync.Pool
	errorHandler func(*Ctx, error)

	// mu guards registration-time state: routes, static mounts, the global
	// middleware list and the active server. It is never taken on the hot path.
	mu     sync.Mutex
	server *http.Server

	// Hot-path state is read lock-free through atomics. Every change to
	// middleware or the 404 handler bumps chainVersion, which tells routes to
	// rebuild their cached handler chains on the next request.
	globals       atomic.Pointer[[]HandlerFunc]
	notFound      atomic.Pointer[HandlerFunc]
	notFoundChain atomic.Pointer[cachedChain]
	chainVersion  atomic.Uint64
}

// cachedChain is a prebuilt handler chain tagged with the chainVersion it was built for.
type cachedChain struct {
	version  uint64
	handlers []HandlerFunc
}

type staticMount struct {
	prefix  string
	dir     string
	handler http.Handler
}

// New creates a new latte application with an optional configuration.
func New(cfg ...Config) *App {
	var c Config
	if len(cfg) > 0 {
		c = cfg[0]
	}
	if c.MaxBodyBytes <= 0 {
		c.MaxBodyBytes = defaultMaxBodyBytes
	}
	if c.StaticPrefix == "" {
		c.StaticPrefix = "/"
	}

	app := &App{
		config:   c,
		trees:    make(map[string]*radixNode, 8),
		envStore: newConfigStore(),
	}

	app.ctxPool.New = func() any {
		return &Ctx{app: app}
	}
	app.bufPool.New = func() any {
		b := new(bytes.Buffer)
		b.Grow(1024)
		return b
	}

	app.errorHandler = defaultErrorHandler
	if c.ErrorHandler != nil {
		app.errorHandler = c.ErrorHandler
	}

	nf := HandlerFunc(defaultNotFoundHandler)
	if c.NotFoundHandler != nil {
		nf = c.NotFoundHandler
	}
	app.notFound.Store(&nf)

	// Load environment / TOML files if configured.
	var configFiles []string
	if c.Env != "" {
		configFiles = append(configFiles, c.Env)
	}
	if c.Ambient != "" && c.Ambient != c.Env {
		configFiles = append(configFiles, c.Ambient)
	}
	configFiles = append(configFiles, c.EnvFiles...)
	for _, f := range configFiles {
		if f == "" {
			continue
		}
		if err := app.LoadConfig(f); err != nil {
			log.Printf("[latte] warning: failed to load config %q: %v", f, err)
		}
	}

	// Initialize the template engine if a View pattern is provided.
	if c.View != "" {
		engine, err := newTemplateEngine(c.View, c.ViewFuncs, c.ReloadTemplates)
		if err != nil {
			log.Printf("[latte] warning: failed to load templates %q: %v", c.View, err)
		} else {
			app.templates = engine
		}
	}

	// Register the static file directory if configured.
	if c.Static != "" {
		app.Static(c.StaticPrefix, c.Static)
	}

	return app
}

func defaultErrorHandler(ctx *Ctx, err error) {
	if err == nil {
		return
	}
	_ = ctx.Status(http.StatusInternalServerError).JSON(Map{
		"error": err.Error(),
	})
}

func defaultNotFoundHandler(ctx *Ctx) {
	_ = ctx.Status(http.StatusNotFound).JSON(Map{
		"error": "route not found",
		"path":  ctx.Path(),
	})
}

// Use registers global middleware that runs for every request, including 404s.
func (a *App) Use(middlewares ...HandlerFunc) *App {
	a.mu.Lock()
	current := a.loadGlobals()
	next := make([]HandlerFunc, 0, len(current)+len(middlewares))
	next = append(next, current...)
	for _, mw := range middlewares {
		if mw != nil {
			next = append(next, mw)
		}
	}
	a.globals.Store(&next)
	a.mu.Unlock()

	a.chainVersion.Add(1)
	return a
}

// NotFound sets a custom 404 handler.
func (a *App) NotFound(handler HandlerFunc) *App {
	if handler != nil {
		a.notFound.Store(&handler)
		a.chainVersion.Add(1)
	}
	return a
}

func (a *App) loadGlobals() []HandlerFunc {
	if p := a.globals.Load(); p != nil {
		return *p
	}
	return nil
}

// notFoundHandlers returns the cached chain "global middleware + 404 handler".
func (a *App) notFoundHandlers() []HandlerFunc {
	v := a.chainVersion.Load()
	if c := a.notFoundChain.Load(); c != nil && c.version == v {
		return c.handlers
	}
	globals := a.loadGlobals()
	handlers := make([]HandlerFunc, 0, len(globals)+1)
	handlers = append(handlers, globals...)
	handlers = append(handlers, *a.notFound.Load())
	a.notFoundChain.Store(&cachedChain{version: v, handlers: handlers})
	return handlers
}

// ServeHTTP implements http.Handler, so App runs directly with net/http or httptest.
func (a *App) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	path := r.URL.Path
	if !a.config.StrictRouting && len(path) > 1 && path[len(path)-1] == '/' {
		path = strings.TrimRight(path, "/")
		if path == "" {
			path = "/"
		}
	}

	ctx := a.ctxPool.Get().(*Ctx)
	ctx.reset(w, r, path)

	if route := a.matchRoute(r.Method, path, ctx); route != nil {
		ctx.routePath = route.pattern
		ctx.handlers = route.handlersFor(a)
		ctx.Next()
		a.releaseCtx(ctx)
		return
	}

	// No dynamic route matched: try the mounted static directories.
	if (r.Method == http.MethodGet || r.Method == http.MethodHead) && len(a.staticMounts) > 0 {
		if a.tryServeStatic(w, r) {
			a.releaseCtx(ctx)
			return
		}
	}

	// Run global middleware followed by the 404 handler.
	ctx.handlers = a.notFoundHandlers()
	ctx.Next()
	a.releaseCtx(ctx)
}

func (a *App) releaseCtx(ctx *Ctx) {
	ctx.clear()
	a.ctxPool.Put(ctx)
}

func (a *App) getBuffer() *bytes.Buffer {
	return a.bufPool.Get().(*bytes.Buffer)
}

func (a *App) putBuffer(b *bytes.Buffer) {
	if b.Cap() > maxPooledBufferCap {
		return // let the GC reclaim oversized buffers
	}
	b.Reset()
	a.bufPool.Put(b)
}

// newServer builds the *http.Server shared by Listen and ListenTLS.
func (a *App) newServer(addr string) *http.Server {
	rht := a.config.ReadHeaderTimeout
	if rht <= 0 {
		rht = defaultReadHeaderTimeout
	}
	srv := &http.Server{
		Addr:              addr,
		Handler:           a,
		ReadTimeout:       a.config.ReadTimeout,
		ReadHeaderTimeout: rht,
		WriteTimeout:      a.config.WriteTimeout,
		IdleTimeout:       a.config.IdleTimeout,
	}
	a.mu.Lock()
	a.server = srv
	a.mu.Unlock()
	return srv
}

// Listen starts the HTTP server on the given address (e.g. ":8080" or "8080").
func (a *App) Listen(addr string) error {
	addr = normalizeAddr(addr)
	if !a.config.DisableBanner {
		a.printBanner(addr)
	}
	err := a.newServer(addr).ListenAndServe()
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

// ListenTLS starts an HTTPS server with the provided certificate and key files.
func (a *App) ListenTLS(addr, certFile, keyFile string) error {
	addr = normalizeAddr(addr)
	if !a.config.DisableBanner {
		a.printBanner(addr + " (TLS)")
	}
	err := a.newServer(addr).ListenAndServeTLS(certFile, keyFile)
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

// ListenWithGracefulShutdown starts the server and waits for SIGINT/SIGTERM to shut down cleanly.
// In-flight requests get up to timeout (default 10s) to finish.
func (a *App) ListenWithGracefulShutdown(addr string, timeout ...time.Duration) error {
	grace := 10 * time.Second
	if len(timeout) > 0 && timeout[0] > 0 {
		grace = timeout[0]
	}

	errCh := make(chan error, 1)
	go func() {
		errCh <- a.Listen(addr)
	}()

	quit := make(chan os.Signal, 1)
	signal.Notify(quit, syscall.SIGINT, syscall.SIGTERM)
	defer signal.Stop(quit)

	select {
	case err := <-errCh:
		return err
	case <-quit:
		ctx, cancel := context.WithTimeout(context.Background(), grace)
		defer cancel()
		return a.Shutdown(ctx)
	}
}

// Shutdown gracefully shuts down the active HTTP server.
func (a *App) Shutdown(ctx context.Context) error {
	a.mu.Lock()
	srv := a.server
	a.mu.Unlock()
	if srv == nil {
		return nil
	}
	return srv.Shutdown(ctx)
}

// Routes returns a snapshot of all registered routes for inspection or debugging.
func (a *App) Routes() []RouteInfo {
	a.mu.Lock()
	defer a.mu.Unlock()
	out := make([]RouteInfo, 0, len(a.routes))
	for _, r := range a.routes {
		r.mu.Lock()
		name := r.name
		r.mu.Unlock()
		out = append(out, RouteInfo{Method: r.method, Pattern: r.pattern, Name: name})
	}
	return out
}

// normalizeAddr turns "8080" into ":8080" and an empty address into ":8080".
func normalizeAddr(addr string) string {
	if addr == "" {
		return ":8080"
	}
	if !strings.Contains(addr, ":") {
		return ":" + addr
	}
	return addr
}

func (a *App) printBanner(addr string) {
	a.mu.Lock()
	n := len(a.routes)
	a.mu.Unlock()
	fmt.Printf("⚡ latte running on http://localhost%s (routes: %d)\n", addr, n)
}

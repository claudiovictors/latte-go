package latte

import (
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
)

// nodeKind identifies what a radix tree node matches.
type nodeKind uint8

const (
	nodeStatic   nodeKind = iota // literal text, e.g. "/users"
	nodeParam                    // one path segment, e.g. ":id"
	nodeWildcard                 // the rest of the path, e.g. "*filepath"
)

// radixNode is a node of the per-method routing tree.
//
// Matching priority at each level is: static children, then the param child,
// then the wildcard child. Static children are indexed by their first byte,
// which is unique among siblings, so at most one static child is tried.
type radixNode struct {
	kind          nodeKind
	prefix        string
	firstByte     byte
	paramName     string
	staticChild   []*radixNode
	paramChild    *radixNode
	wildcardChild *radixNode
	route         *Route
}

// Route represents a registered HTTP route and supports fluent middleware/name configuration.
type Route struct {
	app     *App
	method  string
	pattern string
	handler HandlerFunc

	// mu guards name and middlewares, which only change at registration time.
	mu          sync.Mutex
	name        string
	middlewares []HandlerFunc

	// chain caches "global middleware + route middleware + handler" so the
	// hot path never takes a lock or allocates.
	chain atomic.Pointer[cachedChain]
}

// RouteInfo describes a registered route for inspection.
type RouteInfo struct {
	Method  string
	Pattern string
	Name    string
}

// Use attaches route-specific middleware to this Route.
//
//	app.GET("/dashboard", handler).Use(authMiddleware)
func (r *Route) Use(middlewares ...HandlerFunc) *Route {
	r.mu.Lock()
	for _, mw := range middlewares {
		if mw != nil {
			r.middlewares = append(r.middlewares, mw)
		}
	}
	r.mu.Unlock()
	r.app.chainVersion.Add(1)
	return r
}

// Name assigns a logical name to the route.
func (r *Route) Name(name string) *Route {
	r.mu.Lock()
	r.name = name
	r.mu.Unlock()
	return r
}

// handlersFor returns the cached handler chain, rebuilding it when the app's
// middleware configuration changed since it was built.
func (r *Route) handlersFor(a *App) []HandlerFunc {
	v := a.chainVersion.Load()
	if c := r.chain.Load(); c != nil && c.version == v {
		return c.handlers
	}

	globals := a.loadGlobals()
	r.mu.Lock()
	handlers := make([]HandlerFunc, 0, len(globals)+len(r.middlewares)+1)
	handlers = append(handlers, globals...)
	handlers = append(handlers, r.middlewares...)
	r.mu.Unlock()
	handlers = append(handlers, r.handler)

	r.chain.Store(&cachedChain{version: v, handlers: handlers})
	return handlers
}

// RouteGroup groups routes under a shared URL prefix and/or middleware stack.
type RouteGroup struct {
	app         *App
	prefix      string
	middlewares []HandlerFunc
}

// Group creates a route group with a URL prefix and optional middleware.
//
//	api := app.Group("/api/v1", authMiddleware)
//	api.GET("/me", meHandler) // GET /api/v1/me
func (a *App) Group(prefix string, middlewares ...HandlerFunc) *RouteGroup {
	return &RouteGroup{
		app:         a,
		prefix:      normalizeGroupPrefix(prefix),
		middlewares: filterNilHandlers(middlewares),
	}
}

// With creates a scoped builder with the given middleware for the routes registered through it.
//
//	app.With(authMiddleware).GET("/dashboard", dashboardHandler)
func (a *App) With(middlewares ...HandlerFunc) *RouteGroup {
	return &RouteGroup{
		app:         a,
		middlewares: filterNilHandlers(middlewares),
	}
}

// Use appends middleware to this RouteGroup. It only affects routes registered afterwards.
func (g *RouteGroup) Use(middlewares ...HandlerFunc) *RouteGroup {
	g.middlewares = append(g.middlewares, filterNilHandlers(middlewares)...)
	return g
}

// Group creates a nested RouteGroup that inherits this group's prefix and middleware.
func (g *RouteGroup) Group(prefix string, middlewares ...HandlerFunc) *RouteGroup {
	combined := make([]HandlerFunc, 0, len(g.middlewares)+len(middlewares))
	combined = append(combined, g.middlewares...)
	combined = append(combined, filterNilHandlers(middlewares)...)
	return &RouteGroup{
		app:         g.app,
		prefix:      joinPaths(g.prefix, prefix),
		middlewares: combined,
	}
}

// With creates a scoped RouteGroup inheriting this group's prefix and middleware plus extra ones.
func (g *RouteGroup) With(middlewares ...HandlerFunc) *RouteGroup {
	return g.Group("", middlewares...)
}

// --- App route registration ---

// GET registers a handler for GET requests.
func (a *App) GET(path string, handler HandlerFunc) *Route {
	return a.addRoute(http.MethodGet, path, handler, nil)
}

// POST registers a handler for POST requests.
func (a *App) POST(path string, handler HandlerFunc) *Route {
	return a.addRoute(http.MethodPost, path, handler, nil)
}

// PUT registers a handler for PUT requests.
func (a *App) PUT(path string, handler HandlerFunc) *Route {
	return a.addRoute(http.MethodPut, path, handler, nil)
}

// DELETE registers a handler for DELETE requests.
func (a *App) DELETE(path string, handler HandlerFunc) *Route {
	return a.addRoute(http.MethodDelete, path, handler, nil)
}

// PATCH registers a handler for PATCH requests.
func (a *App) PATCH(path string, handler HandlerFunc) *Route {
	return a.addRoute(http.MethodPatch, path, handler, nil)
}

// OPTIONS registers a handler for OPTIONS requests.
func (a *App) OPTIONS(path string, handler HandlerFunc) *Route {
	return a.addRoute(http.MethodOptions, path, handler, nil)
}

// HEAD registers a handler for HEAD requests.
func (a *App) HEAD(path string, handler HandlerFunc) *Route {
	return a.addRoute(http.MethodHead, path, handler, nil)
}

// WEBHOOK registers a POST endpoint intended for receiving HTTP webhooks.
func (a *App) WEBHOOK(path string, handler HandlerFunc) *Route {
	return a.addRoute(http.MethodPost, path, handler, nil)
}

// ANY registers the handler for all standard HTTP methods.
func (a *App) ANY(path string, handler HandlerFunc) []*Route {
	return a.Match(allHTTPMethods, path, handler)
}

// Match registers a handler for a custom list of HTTP methods.
func (a *App) Match(methods []string, path string, handler HandlerFunc) []*Route {
	routes := make([]*Route, 0, len(methods))
	for _, m := range methods {
		routes = append(routes, a.addRoute(strings.ToUpper(m), path, handler, nil))
	}
	return routes
}

// --- RouteGroup route registration ---

// GET registers a handler for GET requests under the group prefix.
func (g *RouteGroup) GET(path string, handler HandlerFunc) *Route {
	return g.add(http.MethodGet, path, handler)
}

// POST registers a handler for POST requests under the group prefix.
func (g *RouteGroup) POST(path string, handler HandlerFunc) *Route {
	return g.add(http.MethodPost, path, handler)
}

// PUT registers a handler for PUT requests under the group prefix.
func (g *RouteGroup) PUT(path string, handler HandlerFunc) *Route {
	return g.add(http.MethodPut, path, handler)
}

// DELETE registers a handler for DELETE requests under the group prefix.
func (g *RouteGroup) DELETE(path string, handler HandlerFunc) *Route {
	return g.add(http.MethodDelete, path, handler)
}

// PATCH registers a handler for PATCH requests under the group prefix.
func (g *RouteGroup) PATCH(path string, handler HandlerFunc) *Route {
	return g.add(http.MethodPatch, path, handler)
}

// OPTIONS registers a handler for OPTIONS requests under the group prefix.
func (g *RouteGroup) OPTIONS(path string, handler HandlerFunc) *Route {
	return g.add(http.MethodOptions, path, handler)
}

// HEAD registers a handler for HEAD requests under the group prefix.
func (g *RouteGroup) HEAD(path string, handler HandlerFunc) *Route {
	return g.add(http.MethodHead, path, handler)
}

// WEBHOOK registers a POST webhook endpoint under the group prefix.
func (g *RouteGroup) WEBHOOK(path string, handler HandlerFunc) *Route {
	return g.add(http.MethodPost, path, handler)
}

// ANY registers the handler for all standard HTTP methods under the group prefix.
func (g *RouteGroup) ANY(path string, handler HandlerFunc) []*Route {
	return g.Match(allHTTPMethods, path, handler)
}

// Match registers a handler for a custom list of HTTP methods under the group prefix.
func (g *RouteGroup) Match(methods []string, path string, handler HandlerFunc) []*Route {
	routes := make([]*Route, 0, len(methods))
	for _, m := range methods {
		routes = append(routes, g.add(strings.ToUpper(m), path, handler))
	}
	return routes
}

func (g *RouteGroup) add(method, path string, handler HandlerFunc) *Route {
	return g.app.addRoute(method, joinPaths(g.prefix, path), handler, g.middlewares)
}

var allHTTPMethods = []string{
	http.MethodGet,
	http.MethodPost,
	http.MethodPut,
	http.MethodDelete,
	http.MethodPatch,
	http.MethodOptions,
	http.MethodHead,
}

// --- Static files ---

// Static mounts a directory to serve static assets at the given URL prefix.
// Static files are only checked when no dynamic route matches.
//
//	app.Static("/public", "./public") // GET /public/style.css -> ./public/style.css
func (a *App) Static(prefix, dir string) *App {
	if prefix == "" {
		prefix = "/"
	}
	if !strings.HasPrefix(prefix, "/") {
		prefix = "/" + prefix
	}
	if prefix != "/" && !strings.HasSuffix(prefix, "/") {
		prefix += "/"
	}

	cleanDir := filepath.Clean(dir)
	fileServer := http.FileServer(http.Dir(cleanDir))
	var handler http.Handler = fileServer
	if prefix != "/" {
		handler = http.StripPrefix(strings.TrimSuffix(prefix, "/"), fileServer)
	}

	a.mu.Lock()
	a.staticMounts = append(a.staticMounts, staticMount{
		prefix:  prefix,
		dir:     cleanDir,
		handler: handler,
	})
	a.mu.Unlock()
	return a
}

// tryServeStatic serves the request from a static mount if a matching file exists.
// Directories are only served when they contain an index.html (no directory listings).
func (a *App) tryServeStatic(w http.ResponseWriter, r *http.Request) bool {
	reqPath := r.URL.Path
	for _, m := range a.staticMounts {
		if !strings.HasPrefix(reqPath, m.prefix) && reqPath+"/" != m.prefix {
			continue
		}
		rel := strings.TrimPrefix(strings.TrimPrefix(reqPath, m.prefix), "/")
		if rel == "" {
			rel = "index.html"
		}

		// Reject path traversal before touching the filesystem.
		cleanRel := filepath.Clean(rel)
		if cleanRel == ".." || strings.HasPrefix(cleanRel, ".."+string(filepath.Separator)) {
			continue
		}

		fullPath := filepath.Join(m.dir, cleanRel)
		info, err := os.Stat(fullPath)
		if err != nil {
			continue
		}
		if info.IsDir() {
			if _, err := os.Stat(filepath.Join(fullPath, "index.html")); err != nil {
				continue
			}
		}
		m.handler.ServeHTTP(w, r)
		return true
	}
	return false
}

// --- Route tree construction ---

func (a *App) addRoute(method, pattern string, handler HandlerFunc, groupMiddlewares []HandlerFunc) *Route {
	if handler == nil {
		panic("latte: route handler cannot be nil for " + method + " " + pattern)
	}
	pattern = normalizeRoutePattern(pattern, a.config.StrictRouting)

	var mws []HandlerFunc
	if len(groupMiddlewares) > 0 {
		mws = make([]HandlerFunc, len(groupMiddlewares))
		copy(mws, groupMiddlewares)
	}

	route := &Route{
		app:         a,
		method:      method,
		pattern:     pattern,
		handler:     handler,
		middlewares: mws,
	}

	a.mu.Lock()
	defer a.mu.Unlock()

	root := a.trees[method]
	if root == nil {
		root = &radixNode{kind: nodeStatic}
		a.trees[method] = root
	}
	root.insert(tokenizePattern(pattern), route)
	a.routes = append(a.routes, route)
	return route
}

func (a *App) matchRoute(method, path string, ctx *Ctx) *Route {
	root := a.trees[method]
	if root == nil {
		return nil
	}
	return root.search(path, ctx)
}

type routeToken struct {
	kind  nodeKind
	value string
}

// tokenizePattern splits "/users/:id/*rest" into static, param and wildcard tokens.
func tokenizePattern(pattern string) []routeToken {
	var tokens []routeToken
	n := len(pattern)
	staticStart := 0

	for i := 0; i < n; {
		switch pattern[i] {
		case ':':
			if i > staticStart {
				tokens = append(tokens, routeToken{kind: nodeStatic, value: pattern[staticStart:i]})
			}
			j := i + 1
			for j < n && pattern[j] != '/' {
				j++
			}
			name := pattern[i+1 : j]
			if name == "" {
				panic("latte: empty parameter name in route " + pattern)
			}
			tokens = append(tokens, routeToken{kind: nodeParam, value: name})
			i, staticStart = j, j
		case '*':
			if i > staticStart {
				tokens = append(tokens, routeToken{kind: nodeStatic, value: pattern[staticStart:i]})
			}
			name := pattern[i+1:]
			if name == "" {
				name = "wildcard"
			}
			tokens = append(tokens, routeToken{kind: nodeWildcard, value: name})
			i, staticStart = n, n
		default:
			i++
		}
	}

	if staticStart < n {
		tokens = append(tokens, routeToken{kind: nodeStatic, value: pattern[staticStart:]})
	}
	return tokens
}

// insert adds a route to the tree. It panics on duplicate routes and on
// conflicting parameter names at the same position (e.g. "/u/:id" and
// "/u/:name"), because the second route would silently read an empty param.
func (n *radixNode) insert(tokens []routeToken, route *Route) {
	if len(tokens) == 0 {
		if n.route != nil {
			panic(fmt.Sprintf("latte: duplicate route %s %s (already registered as %s)",
				route.method, route.pattern, n.route.pattern))
		}
		n.route = route
		return
	}

	tok, rest := tokens[0], tokens[1:]

	switch tok.kind {
	case nodeStatic:
		n.insertStatic(tok.value, rest, route)

	case nodeParam:
		if n.paramChild == nil {
			n.paramChild = &radixNode{kind: nodeParam, paramName: tok.value}
		} else if n.paramChild.paramName != tok.value {
			panic(fmt.Sprintf("latte: route %s %s uses param :%s where another route uses :%s",
				route.method, route.pattern, tok.value, n.paramChild.paramName))
		}
		n.paramChild.insert(rest, route)

	case nodeWildcard:
		if n.wildcardChild == nil {
			n.wildcardChild = &radixNode{kind: nodeWildcard, paramName: tok.value}
		} else if n.wildcardChild.paramName != tok.value {
			panic(fmt.Sprintf("latte: route %s %s uses wildcard *%s where another route uses *%s",
				route.method, route.pattern, tok.value, n.wildcardChild.paramName))
		}
		if n.wildcardChild.route != nil {
			panic(fmt.Sprintf("latte: duplicate route %s %s", route.method, route.pattern))
		}
		n.wildcardChild.route = route
	}
}

func (n *radixNode) insertStatic(seg string, rest []routeToken, route *Route) {
	for _, child := range n.staticChild {
		if child.firstByte != seg[0] {
			continue
		}
		lcp := longestCommonPrefix(child.prefix, seg)
		if lcp < len(child.prefix) {
			// Split the existing child at the common prefix.
			splitChild := &radixNode{
				kind:          nodeStatic,
				prefix:        child.prefix[lcp:],
				firstByte:     child.prefix[lcp],
				staticChild:   child.staticChild,
				paramChild:    child.paramChild,
				wildcardChild: child.wildcardChild,
				route:         child.route,
			}
			child.prefix = child.prefix[:lcp]
			child.staticChild = []*radixNode{splitChild}
			child.paramChild = nil
			child.wildcardChild = nil
			child.route = nil
		}

		if lcp < len(seg) {
			child.insertStatic(seg[lcp:], rest, route)
		} else {
			child.insert(rest, route)
		}
		return
	}

	newChild := &radixNode{kind: nodeStatic, prefix: seg, firstByte: seg[0]}
	n.staticChild = append(n.staticChild, newChild)
	newChild.insert(rest, route)
}

// search walks the tree and fills ctx params along the way. On a failed
// branch the param count is rolled back so backtracking stays correct.
func (n *radixNode) search(path string, ctx *Ctx) *Route {
	switch n.kind {
	case nodeStatic:
		if len(n.prefix) > 0 {
			if !strings.HasPrefix(path, n.prefix) {
				return nil
			}
			path = path[len(n.prefix):]
		}
	case nodeParam:
		end := strings.IndexByte(path, '/')
		if end == -1 {
			end = len(path)
		}
		if end == 0 {
			return nil
		}
		ctx.setParam(n.paramName, path[:end])
		path = path[end:]
	case nodeWildcard:
		ctx.setParam(n.paramName, path)
		return n.route
	}

	if len(path) == 0 {
		if n.route != nil {
			return n.route
		}
		if n.wildcardChild != nil && n.wildcardChild.route != nil {
			ctx.setParam(n.wildcardChild.paramName, "")
			return n.wildcardChild.route
		}
		return nil
	}

	first := path[0]
	for _, child := range n.staticChild {
		if child.firstByte == first {
			if r := child.search(path, ctx); r != nil {
				return r
			}
			break
		}
	}

	if n.paramChild != nil {
		saved := ctx.paramCount
		if r := n.paramChild.search(path, ctx); r != nil {
			return r
		}
		ctx.rollbackParams(saved)
	}

	if n.wildcardChild != nil {
		saved := ctx.paramCount
		if r := n.wildcardChild.search(path, ctx); r != nil {
			return r
		}
		ctx.rollbackParams(saved)
	}

	return nil
}

func longestCommonPrefix(a, b string) int {
	limit := len(a)
	if len(b) < limit {
		limit = len(b)
	}
	i := 0
	for i < limit && a[i] == b[i] {
		i++
	}
	return i
}

func normalizeRoutePattern(p string, strict bool) string {
	if p == "" {
		return "/"
	}
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	if !strict && len(p) > 1 && strings.HasSuffix(p, "/") {
		p = strings.TrimRight(p, "/")
		if p == "" {
			p = "/"
		}
	}
	return p
}

func normalizeGroupPrefix(p string) string {
	if p == "" || p == "/" {
		return ""
	}
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	return strings.TrimRight(p, "/")
}

func joinPaths(prefix, p string) string {
	if prefix == "" {
		if p == "" {
			return "/"
		}
		return p
	}
	if p == "" || p == "/" {
		return prefix
	}
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	return prefix + p
}

func filterNilHandlers(mws []HandlerFunc) []HandlerFunc {
	if len(mws) == 0 {
		return nil
	}
	out := make([]HandlerFunc, 0, len(mws))
	for _, mw := range mws {
		if mw != nil {
			out = append(out, mw)
		}
	}
	return out
}

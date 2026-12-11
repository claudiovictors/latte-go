package latte_test

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	latte "github.com/claudiovictors/latte-go"
)

func TestRoutingAndParams(t *testing.T) {
	app := latte.New(latte.Config{DisableBanner: true})

	app.GET("/", func(ctx *latte.Ctx) {
		_ = ctx.JSON(http.StatusOK, latte.Map{"ok": true})
	})

	app.GET("/users/me", func(ctx *latte.Ctx) {
		_ = ctx.JSON(latte.Map{"route": "static-me"})
	})

	app.GET("/users/:id", func(ctx *latte.Ctx) {
		id := ctx.ParamInt("id")
		if id <= 0 {
			_ = ctx.Status(404).Map(latte.Map{"message": "user not found"})
			return
		}
		_ = ctx.JSON(latte.Map{"id": id, "raw": ctx.Param("id")})
	})

	app.GET("/users/:id/score/:val", func(ctx *latte.Ctx) {
		_ = ctx.JSON(latte.Map{
			"id":    ctx.ParamInt("id"),
			"score": ctx.ParamFloat("val"),
		})
	})

	// Backtracking: /users/admin/dashboard vs /users/:id/edit
	app.GET("/users/admin/dashboard", func(ctx *latte.Ctx) {
		_ = ctx.Send("admin-dashboard")
	})
	app.GET("/users/:id/edit", func(ctx *latte.Ctx) {
		_ = ctx.Send("edit-" + ctx.Param("id"))
	})

	app.GET("/files/*filepath", func(ctx *latte.Ctx) {
		_ = ctx.Text(ctx.Param("filepath"))
	})

	cases := []struct {
		path   string
		status int
		want   string
	}{
		{"/", 200, `{"ok":true}`},
		{"/users/me", 200, `{"route":"static-me"}`},
		{"/users/42", 200, `"id":42`},
		{"/users/abc", 404, `"message":"user not found"`},
		{"/users/7/score/9.5", 200, `"score":9.5`},
		{"/users/admin/dashboard", 200, `admin-dashboard`},
		{"/users/admin/edit", 200, `edit-admin`},
		{"/files/css/app.css", 200, `css/app.css`},
	}

	for _, tc := range cases {
		req := httptest.NewRequest(http.MethodGet, tc.path, nil)
		rec := httptest.NewRecorder()
		app.ServeHTTP(rec, req)

		if rec.Code != tc.status {
			t.Fatalf("GET %s: status = %d, want %d (body: %s)", tc.path, rec.Code, tc.status, rec.Body.String())
		}
		if !strings.Contains(rec.Body.String(), tc.want) {
			t.Fatalf("GET %s: body = %q, want substring %q", tc.path, rec.Body.String(), tc.want)
		}
	}
}

func TestHTTPMethodsAndWebhook(t *testing.T) {
	app := latte.New(latte.Config{DisableBanner: true})

	app.POST("/items", func(ctx *latte.Ctx) { _ = ctx.Send(201, "POST") })
	app.PUT("/items", func(ctx *latte.Ctx) { _ = ctx.Send("PUT") })
	app.DELETE("/items", func(ctx *latte.Ctx) { _ = ctx.Send("DELETE") })
	app.PATCH("/items", func(ctx *latte.Ctx) { _ = ctx.Send("PATCH") })
	app.OPTIONS("/items", func(ctx *latte.Ctx) { _ = ctx.Send("OPTIONS") })
	app.HEAD("/items", func(ctx *latte.Ctx) { _ = ctx.SendStatus(204) })
	app.ANY("/ping", func(ctx *latte.Ctx) { _ = ctx.Text(ctx.Method()) })

	secret := "super-secret"
	app.With(latte.WebhookHMAC(secret)).WEBHOOK("/hooks/stripe", func(ctx *latte.Ctx) {
		_ = ctx.JSON(latte.Map{"received": ctx.BodyString()})
	})

	for _, m := range []string{"POST", "PUT", "DELETE", "PATCH", "OPTIONS"} {
		req := httptest.NewRequest(m, "/items", nil)
		rec := httptest.NewRecorder()
		app.ServeHTTP(rec, req)
		if rec.Body.String() != m {
			t.Fatalf("%s /items: got %q", m, rec.Body.String())
		}
	}

	// ANY check
	for _, m := range []string{"GET", "POST", "PATCH"} {
		req := httptest.NewRequest(m, "/ping", nil)
		rec := httptest.NewRecorder()
		app.ServeHTTP(rec, req)
		if rec.Body.String() != m {
			t.Fatalf("%s /ping: got %q", m, rec.Body.String())
		}
	}

	// WEBHOOK HMAC verification
	payload := []byte(`{"event":"invoice.paid"}`)
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write(payload)
	sig := "sha256=" + hex.EncodeToString(mac.Sum(nil))

	reqBad := httptest.NewRequest(http.MethodPost, "/hooks/stripe", bytes.NewReader(payload))
	recBad := httptest.NewRecorder()
	app.ServeHTTP(recBad, reqBad)
	if recBad.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 without signature, got %d", recBad.Code)
	}

	reqOK := httptest.NewRequest(http.MethodPost, "/hooks/stripe", bytes.NewReader(payload))
	reqOK.Header.Set("X-Hub-Signature-256", sig)
	recOK := httptest.NewRecorder()
	app.ServeHTTP(recOK, reqOK)
	if recOK.Code != http.StatusOK {
		t.Fatalf("expected 200 with valid HMAC, got %d (%s)", recOK.Code, recOK.Body.String())
	}
}

func TestMiddlewarePatterns(t *testing.T) {
	app := latte.New(latte.Config{DisableBanner: true})

	var order []string
	app.Use(func(ctx *latte.Ctx) {
		order = append(order, "global-before")
		ctx.Next()
		order = append(order, "global-after")
	})

	auth := func(ctx *latte.Ctx) {
		if ctx.Header("Authorization") != "Bearer ok" {
			ctx.AbortWithJSON(http.StatusUnauthorized, latte.Map{"error": "unauthorized"})
			return
		}
		order = append(order, "auth")
		ctx.Set("user", "claudio")
		ctx.Next()
	}

	// Pattern 1: app.With(mw).GET(...)
	app.With(auth).GET("/dashboard", func(ctx *latte.Ctx) {
		order = append(order, "dashboard")
		_ = ctx.JSON(latte.Map{"user": ctx.GetString("user")})
	})

	// Pattern 2: route.Use(mw)
	app.GET("/profile", func(ctx *latte.Ctx) {
		_ = ctx.Text(ctx.GetString("user"))
	}).Use(auth)

	// Pattern 3: Group
	api := app.Group("/api", auth)
	api.GET("/me", func(ctx *latte.Ctx) {
		_ = ctx.Text("api:" + ctx.GetString("user"))
	})

	// Unauthorized request
	req := httptest.NewRequest(http.MethodGet, "/dashboard", nil)
	rec := httptest.NewRecorder()
	app.ServeHTTP(rec, req)
	if rec.Code != 401 {
		t.Fatalf("expected 401, got %d", rec.Code)
	}

	// Authorized request
	order = nil
	req = httptest.NewRequest(http.MethodGet, "/dashboard", nil)
	req.Header.Set("Authorization", "Bearer ok")
	rec = httptest.NewRecorder()
	app.ServeHTTP(rec, req)
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), `"user":"claudio"`) {
		t.Fatalf("unexpected /dashboard response: %d %s", rec.Code, rec.Body.String())
	}
	wantOrder := "global-before,auth,dashboard,global-after"
	if strings.Join(order, ",") != wantOrder {
		t.Fatalf("middleware order = %v, want %s", order, wantOrder)
	}

	// Route .Use() and Group
	for _, tc := range []struct {
		path string
		want string
	}{
		{"/profile", "claudio"},
		{"/api/me", "api:claudio"},
	} {
		req := httptest.NewRequest(http.MethodGet, tc.path, nil)
		req.Header.Set("Authorization", "Bearer ok")
		rec := httptest.NewRecorder()
		app.ServeHTTP(rec, req)
		if rec.Code != 200 || rec.Body.String() != tc.want {
			t.Fatalf("%s: got %d %q, want %q", tc.path, rec.Code, rec.Body.String(), tc.want)
		}
	}
}

func TestMultipartFormUploadAndBind(t *testing.T) {
	tmpDir := t.TempDir()
	uploadDir := filepath.Join(tmpDir, "uploads")

	app := latte.New(latte.Config{DisableBanner: true})

	app.POST("/users", func(ctx *latte.Ctx) {
		name := ctx.Form("name")
		age := ctx.FormInt("age")
		file := ctx.FormFile("avatar")
		if file == nil {
			_ = ctx.Status(400).Map(latte.Map{"error": "avatar required"})
			return
		}
		saved, err := ctx.Move(uploadDir, file)
		if err != nil {
			_ = ctx.Status(500).Map(latte.Map{"error": err.Error()})
			return
		}
		_ = ctx.JSON(201, latte.Map{
			"name":  name,
			"age":   age,
			"saved": filepath.Base(saved),
		})
	})

	type createReq struct {
		Name string `json:"name" form:"name"`
		Age  int    `json:"age" form:"age"`
	}

	app.POST("/bind", func(ctx *latte.Ctx) {
		var payload createReq
		if err := ctx.Bind(&payload); err != nil {
			_ = ctx.Status(400).Map(latte.Map{"error": err.Error()})
			return
		}
		_ = ctx.JSON(payload)
	})

	var body bytes.Buffer
	writer := multipart.NewWriter(&body)
	_ = writer.WriteField("name", "Maria")
	_ = writer.WriteField("age", "29")
	part, _ := writer.CreateFormFile("avatar", "../../evil/pic.png")
	_, _ = io.WriteString(part, "png-binary-data")
	_ = writer.Close()

	req := httptest.NewRequest(http.MethodPost, "/users", &body)
	req.Header.Set("Content-Type", writer.FormDataContentType())
	rec := httptest.NewRecorder()
	app.ServeHTTP(rec, req)

	if rec.Code != 201 {
		t.Fatalf("POST /users: code=%d body=%s", rec.Code, rec.Body.String())
	}
	savedFile := filepath.Join(uploadDir, "pic.png")
	raw, err := os.ReadFile(savedFile)
	if err != nil || string(raw) != "png-binary-data" {
		t.Fatalf("uploaded file not saved safely at %s: err=%v", savedFile, err)
	}

	// JSON bind
	reqJSON := httptest.NewRequest(http.MethodPost, "/bind", strings.NewReader(`{"name":"Ana","age":31}`))
	reqJSON.Header.Set("Content-Type", "application/json")
	recJSON := httptest.NewRecorder()
	app.ServeHTTP(recJSON, reqJSON)
	if recJSON.Code != 200 || !strings.Contains(recJSON.Body.String(), `"name":"Ana"`) {
		t.Fatalf("JSON bind failed: %d %s", recJSON.Code, recJSON.Body.String())
	}

	// Form bind
	form := url.Values{}
	form.Set("name", "Pedro")
	form.Set("age", "40")
	reqForm := httptest.NewRequest(http.MethodPost, "/bind", strings.NewReader(form.Encode()))
	reqForm.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	recForm := httptest.NewRecorder()
	app.ServeHTTP(recForm, reqForm)
	if recForm.Code != 200 || !strings.Contains(recForm.Body.String(), `"age":40`) {
		t.Fatalf("Form bind failed: %d %s", recForm.Code, recForm.Body.String())
	}
}

func TestTemplatesStaticAndConfig(t *testing.T) {
	tmp := t.TempDir()
	viewsDir := filepath.Join(tmp, "views")
	publicDir := filepath.Join(tmp, "public")
	_ = os.MkdirAll(viewsDir, 0o755)
	_ = os.MkdirAll(publicDir, 0o755)

	_ = os.WriteFile(filepath.Join(viewsDir, "index.html"), []byte(`<h1>{{upper .title}}</h1>`), 0o644)
	_ = os.WriteFile(filepath.Join(publicDir, "app.css"), []byte(`body { color: #111; }`), 0o644)

	envPath := filepath.Join(tmp, ".env")
	_ = os.WriteFile(envPath, []byte("APP_NAME=\"latte Web\"\nAPP_PORT=9090\nDEBUG=true # inline comment\n"), 0o644)

	tomlPath := filepath.Join(tmp, "config.toml")
	_ = os.WriteFile(tomlPath, []byte("[server]\nhost = \"127.0.0.1\"\nport = 8081\n"), 0o644)

	app := latte.New(latte.Config{
		View:          filepath.Join(viewsDir, "*.html"),
		Static:        publicDir,
		EnvFiles:      []string{envPath, tomlPath},
		DisableBanner: true,
	})

	app.GET("/", func(ctx *latte.Ctx) {
		_ = ctx.Render("index", latte.Map{"title": ctx.Env("APP_NAME")})
	})

	// Template render
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	rec := httptest.NewRecorder()
	app.ServeHTTP(rec, req)
	if rec.Code != 200 || rec.Body.String() != "<h1>latte WEB</h1>" {
		t.Fatalf("template render failed: %d %q", rec.Code, rec.Body.String())
	}

	// Static file
	reqCSS := httptest.NewRequest(http.MethodGet, "/app.css", nil)
	recCSS := httptest.NewRecorder()
	app.ServeHTTP(recCSS, reqCSS)
	if recCSS.Code != 200 || !strings.Contains(recCSS.Body.String(), "color: #111") {
		t.Fatalf("static serve failed: %d %q", recCSS.Code, recCSS.Body.String())
	}

	// Config values
	if app.EnvInt("APP_PORT") != 9090 || !app.EnvBool("DEBUG") {
		t.Fatalf("dotenv parsing failed: port=%d debug=%v", app.EnvInt("APP_PORT"), app.EnvBool("DEBUG"))
	}
	if app.Env("server.host") != "127.0.0.1" || app.EnvInt("SERVER_PORT") != 8081 {
		t.Fatalf("toml parsing failed: host=%q port=%d", app.Env("server.host"), app.EnvInt("SERVER_PORT"))
	}

	var tomlCfg struct {
		Server struct {
			Host string `toml:"host"`
			Port int    `toml:"port"`
		} `toml:"server"`
	}
	if err := app.BindConfig(&tomlCfg); err != nil || tomlCfg.Server.Port != 8081 {
		t.Fatalf("BindConfig failed: err=%v cfg=%+v", err, tomlCfg)
	}
}

func TestBuiltinMiddlewares(t *testing.T) {
	app := latte.New(latte.Config{DisableBanner: true})
	app.Use(
		latte.Recover(),
		latte.RequestID(),
		latte.SecureHeaders(),
		latte.CORS(),
	)

	app.GET("/panic", func(ctx *latte.Ctx) {
		panic("boom")
	})

	app.With(latte.RateLimit(2, time.Minute)).GET("/limited", func(ctx *latte.Ctx) {
		_ = ctx.Text("ok")
	})

	// Recover
	rec := httptest.NewRecorder()
	app.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/panic", nil))
	if rec.Code != 500 || rec.Header().Get("X-Request-ID") == "" || rec.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Fatalf("recover/headers failed: code=%d headers=%v", rec.Code, rec.Header())
	}

	// RateLimit
	for i := 0; i < 3; i++ {
		r := httptest.NewRequest(http.MethodGet, "/limited", nil)
		r.RemoteAddr = "10.0.0.1:1234"
		w := httptest.NewRecorder()
		app.ServeHTTP(w, r)
		if i < 2 && w.Code != 200 {
			t.Fatalf("request %d expected 200, got %d", i, w.Code)
		}
		if i == 2 && w.Code != http.StatusTooManyRequests {
			t.Fatalf("request 3 expected 429, got %d", w.Code)
		}
	}
}

func BenchmarkStaticJSON(b *testing.B) {
	app := latte.New(latte.Config{DisableBanner: true})
	payload := latte.Map{"hello": "world"}
	app.GET("/json", func(ctx *latte.Ctx) {
		_ = ctx.JSON(payload)
	})

	req := httptest.NewRequest(http.MethodGet, "/json", nil)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		rec := httptest.NewRecorder()
		app.ServeHTTP(rec, req)
	}
}

func BenchmarkParamRoute(b *testing.B) {
	app := latte.New(latte.Config{DisableBanner: true})
	app.GET("/users/:id/posts/:pid", func(ctx *latte.Ctx) {
		_ = ctx.Text(ctx.Param("id"))
	})

	req := httptest.NewRequest(http.MethodGet, "/users/123/posts/456", nil)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		rec := httptest.NewRecorder()
		app.ServeHTTP(rec, req)
	}
}

func BenchmarkCtxParamNoAlloc(b *testing.B) {
	app := latte.New(latte.Config{DisableBanner: true})
	app.GET("/users/:id", func(ctx *latte.Ctx) {
		id := ctx.Param("id")
		_, _ = json.Marshal(id)
		_ = ctx.SendStatus(200)
	})
	req := httptest.NewRequest(http.MethodGet, "/users/42", nil)
	w := discardResponseWriter{header: make(http.Header)}
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		app.ServeHTTP(w, req)
	}
}

type discardResponseWriter struct {
	header http.Header
}

func (d discardResponseWriter) Header() http.Header         { return d.header }
func (d discardResponseWriter) Write(p []byte) (int, error) { return len(p), nil }
func (d discardResponseWriter) WriteHeader(int)             {}

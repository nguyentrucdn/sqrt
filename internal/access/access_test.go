package access

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"sqrt/packs"
)

func find(t *testing.T, files map[string]string, extra ...string) map[string]Route {
	t.Helper()
	dir := t.TempDir()
	for n, s := range files {
		p := filepath.Join(dir, n)
		os.MkdirAll(filepath.Dir(p), 0o755)
		os.WriteFile(p, []byte(s), 0o644)
	}
	rs, _, _, err := Find(context.Background(), dir, packs.Builtin, extra)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]Route{}
	for _, r := range rs {
		out[r.Method+" "+r.Path] = r
	}
	return out
}

// expect compares "METHOD /path who check,check" lines.
func expect(t *testing.T, name string, got map[string]Route, want ...string) {
	t.Helper()
	for _, w := range want {
		f := strings.Fields(w + " -")
		r, ok := got[f[0]+" "+f[1]]
		checks := strings.Join(r.Checks, ",")
		if checks == "" {
			checks = "-"
		}
		if !ok || r.Who != f[2] || checks != f[3] {
			t.Errorf("%s: want %q, got %+v", name, w, r)
		}
	}
	if len(got) != len(want) {
		var all []string
		for k := range got {
			all = append(all, k)
		}
		t.Errorf("%s: %d routes, want %d: %v", name, len(got), len(want), all)
	}
}

func TestFrameworks(t *testing.T) {
	expect(t, "express", find(t, map[string]string{
		"app.js": `const express = require('express')
const orders = require('./routes/orders')
const app = express()
app.use('/api/orders', requireLogin, orders)
app.use('/admin', require('./routes/admin'))
app.get('/health', (req, res) => res.send('ok'))
app.get('/me', requireAuth, (req, res) => {
  res.json(req.user)
})
`,
		"routes/orders.js": `const router = require('express').Router()
router.use(requireLogin)
router.get('/', list)
router.get('/:id', async (req, res) => {
  res.json(await db.orders.find(req.params.id))
})
router.delete('/:id', async (req, res) => {
  const o = await db.orders.find(req.params.id)
  if (o.userId !== req.user.id) return res.sendStatus(404)
})
function list(req, res) { res.json(db.orders.where({ user_id: req.user.id })) }
`,
		"routes/admin.ts":  "import { Router } from 'express'\nconst router = Router()\nrouter.get('/users', isAdmin, users)\n",
		"test/app.test.js": "app.get('/only-in-tests', x)",
	}), "GET /health public -", "GET /me login login", "GET /api/orders login login,owner", "GET /api/orders/{id} owner login", "DELETE /api/orders/{id} owner login,owner", "GET /admin/users admin admin")

	expect(t, "nextjs", find(t, map[string]string{
		"package.json":                           "{}",
		"src/app/(shop)/api/notes/[id]/route.ts": "import { NextResponse } from 'next/server'\nexport async function GET(req, { params }) {\n  const s = await auth()\n}\nexport async function DELETE() {}\n",
		"pages/api/items/index.js":               "export default async function handler(req, res) {}\n",
	}), "GET /api/notes/{id} owner login", "DELETE /api/notes/{id} owner", "GET /api/items unknown")

	expect(t, "flask and fastapi", find(t, map[string]string{
		"main.py":      "from fastapi import FastAPI\nfrom api import users\nfrom api.notes import router\napp = FastAPI()\napp.include_router(users.router, prefix=\"/users\")\napp.include_router(router)\n",
		"api/users.py": "from fastapi import APIRouter\nrouter = APIRouter()\n\n@router.get(\"/{user_id}\")\ndef show(user_id: int, me=Depends(get_current_user)):\n    return db.get(user_id)\n",
		"api/notes.py": "from fastapi import APIRouter\nrouter = APIRouter(prefix=\"/notes\")\n\n@router.post(\"\")\ndef add(n: Note):\n    pass\n",
		"web/views.py": "from flask import Blueprint\nbp = Blueprint('web', __name__, url_prefix='/web')\n\n@bp.route('/bills/<int:bill_id>')\n@login_required\ndef bill(bill_id):\n    return Bill.query.filter_by(id=bill_id, user_id=current_user.id).first_or_404()\n\n@bp.route('/pay', methods=['POST'])\ndef pay():\n    pass\n",
	}), "GET /users/{user_id} owner login", "POST /notes unknown", "GET /web/bills/{bill_id} owner login,owner", "POST /web/pay unknown")

	expect(t, "django", find(t, map[string]string{
		"site/urls.py":  "from django.urls import path, include\nurlpatterns = [\n    path('admin/', admin.site.urls),\n    path('shop/', include('shop.urls')),\n]\n",
		"shop/urls.py":  "from django.urls import path\nfrom . import views\nurlpatterns = [\n    path('orders/<int:pk>/', views.order, name='order'),\n    path('orders/', views.OrderList.as_view()),\n]\n",
		"shop/views.py": "from django.shortcuts import get_object_or_404\n\n@login_required\ndef order(request, pk):\n    return render(get_object_or_404(Order, pk=pk))\n\nclass OrderList(LoginRequiredMixin, ListView):\n    def get_queryset(self):\n        return Order.objects.filter(user=self.request.user)\n",
	}), "GET /shop/orders/{pk}/ owner login", "GET /shop/orders/ login login,owner")

	expect(t, "spring", find(t, map[string]string{
		"src/main/java/A.java": "import org.springframework.web.bind.annotation.*;\n\n@RestController\n@RequestMapping(\"/api/bills\")\n@PreAuthorize(\"isAuthenticated()\")\npublic class A {\n  @GetMapping\n  List<Bill> all() { return repo.findByOwner(who.getName()); }\n\n  @GetMapping(\"/{id}\")\n  Bill one(@PathVariable long id) {\n    return repo.findById(id);\n  }\n\n  @PreAuthorize(\"hasRole('ADMIN')\")\n  @DeleteMapping(value = \"/{id}\")\n  void del(@PathVariable long id) { }\n}\n",
	}), "GET /api/bills login login", "GET /api/bills/{id} owner login", "DELETE /api/bills/{id} admin login,admin")

	expect(t, "rails", find(t, map[string]string{
		"config/routes.rb":                    "Rails.application.routes.draw do\n  resources :posts\n  get '/about', to: 'pages#about'\nend\n",
		"app/controllers/posts_controller.rb": "class PostsController < ApplicationController\n  before_action :authenticate_user!\n\n  def index\n    @posts = current_user.posts.all\n  end\n\n  def show\n    @post = Post.find(params[:id])\n  end\n\n  def update\n    @post = current_user.posts.find(params[:id])\n  end\nend\n",
		"app/controllers/pages_controller.rb": "class PagesController < ApplicationController\n  def about\n  end\nend\n",
	}), "GET /posts login login", "POST /posts login login", "GET /posts/{id} owner login", "PATCH /posts/{id} owner login,owner", "DELETE /posts/{id} owner login", "GET /about unknown")

	expect(t, "laravel", find(t, map[string]string{
		"routes/web.php": "<?php\nuse Illuminate\\Support\\Facades\\Route;\nRoute::get('/orders/{order}', [OrderController::class, 'show'])->middleware('auth');\nRoute::get('/free', fn () => 1);\n",
		"app/Http/Controllers/OrderController.php": "<?php\nclass OrderController {\n  public function show(Order $order) {\n    $this->authorize('view', $order);\n  }\n}\n",
	}), "GET /orders/{order} owner login,owner", "GET /free unknown")

	expect(t, "aspnet", find(t, map[string]string{
		"BillsController.cs": "using Microsoft.AspNetCore.Mvc;\n\n[ApiController]\n[Route(\"api/[controller]\")]\n[Authorize]\npublic class BillsController : ControllerBase\n{\n    [HttpGet(\"{id:int}\")]\n    public Bill One(int id) => db.Bills.Find(id);\n\n    [AllowAnonymous]\n    [HttpGet(\"prices\")]\n    public Price[] Prices() => db.Prices;\n}\n",
		"Program.cs":         "var app = WebApplication.Create();\napp.MapGet(\"/notes/{id}\", (int id) => db.Find(id)).RequireAuthorization();\n",
	}), "GET /api/bills/{id} owner login", "GET /api/bills/prices unknown", "GET /notes/{id} owner login")

	expect(t, "go", find(t, map[string]string{
		"main.go":      "package main\nimport \"net/http\"\nfunc main() {\n\tmux.HandleFunc(\"GET /orders/{id}\", requireLogin(showOrder))\n\tmux.HandleFunc(\"/\", home)\n}\n\nfunc showOrder(w http.ResponseWriter, r *http.Request) {\n\to := find(r.PathValue(\"id\"))\n\tif o.Owner != currentUser(r).ID {\n\t\treturn\n\t}\n}\n",
		"main_test.go": "package main\nfunc x() { mux.HandleFunc(\"GET /test\", y) }\n",
	}), "GET /orders/{id} owner login,owner", "GET / unknown")
}

func TestOpenAPI(t *testing.T) {
	got := find(t, map[string]string{
		"docs/openapi.yaml":  "openapi: 3.1.0\ninfo:\n  title: x\npaths:\n  /pets:\n    get:\n      responses:\n        '200':\n          description: ok\n    post: {}\n  '/pets/{petId}':\n    get:\n      summary: one\ncomponents:\n  /no:\n    get: {}\n",
		"api/swagger.json":   `{"swagger": "2.0", "basePath": "/v1", "paths": {"/bills/{id}": {"get": {}, "parameters": []}}}`,
		"other/openapi.json": "not json",
	})
	expect(t, "openapi", got, "GET /pets unknown", "POST /pets unknown", "GET /pets/{petId} owner", "GET /v1/bills/{id} owner")
	if r := got["GET /pets/{petId}"]; r.List != "/pets" || r.Line != 12 {
		t.Errorf("%+v", r)
	}
}

// Proof that a new language needs only data.
func TestAPackForANewLanguage(t *testing.T) {
	pack := t.TempDir()
	os.WriteFile(filepath.Join(pack, "framework.json"), []byte(`{"name": "phoenix", "files": "router\\.ex$", "needs": "use \\w+, :router",
		"routes": [{"pattern": "(?m)^\\s*(?P<method>get|post|put|patch|delete)\\s+\"(?P<path>[^\"]+)\""}],
		"parameter": ":(\\w+)", "comments": "hash", "groups": [{"pattern": "scope\\s+\"(?P<path>[^\"]+)\"[^\\n]*\\bdo"}], "file_checks": {"login": ["pipe_through[^\\n]*:require_user"]}}`), 0o644)
	files := map[string]string{"lib/web/router.ex": "defmodule R do\n  use Web, :router\n  scope \"/app\", Web do\n    pipe_through [:browser, :require_user]\n    get \"/files/:id\", FileController, :show\n  end\nend\n"}
	if got := find(t, files); len(got) != 0 {
		t.Errorf("%v", got)
	}
	expect(t, "phoenix", find(t, files, pack), "GET /app/files/{id} owner login")
	os.WriteFile(filepath.Join(pack, "framework.json"), []byte(`{"name": "x", "files": "("}`), 0o644)
	if _, _, _, err := Find(context.Background(), t.TempDir(), packs.Builtin, []string{pack}); err == nil {
		t.Error("a faulty pack must be named")
	}
}

func TestMapFile(t *testing.T) {
	file := filepath.Join(t.TempDir(), FileName)
	if _, ok, err := Load(file); ok || err != nil {
		t.Errorf("%v %v", ok, err)
	}
	m := Map{}
	m.Add([]Route{{Method: "GET", Path: "/b/{id}", Who: Owner}, {Method: "GET", Path: "/a", Who: Login}, {Method: "GET", Path: "/b/{other}", Who: Login}})
	if len(m.Routes) != 2 || m.Routes[0].Path != "/a" {
		t.Errorf("%+v", m)
	}
	if err := m.Save(file); err != nil {
		t.Fatal(err)
	}
	m.Routes[1].Who = Public
	m.Confirmed = true
	m.Save(file)
	got, ok, err := Load(file)
	if !ok || err != nil || got.Routes[1].Who != Public || !got.Confirmed {
		t.Errorf("%+v %v", got, err)
	}
	if got.Add([]Route{{Method: "GET", Path: "/b/{id}", Who: Owner}}) != 0 || got.Routes[1].Who != Public {
		t.Error("the user's correction was lost")
	}
	route := func(s string) string { return `{"routes": [` + s + `]}` }
	for _, bad := range []string{"{", `{"confirmd": true}`, route(`{"method": "GET", "path": "http://x/", "who": "login"}`), route(`{"method": "GET", "path": "//evil.example/x", "who": "login"}`),
		route(`{"method": "RUN", "path": "/", "who": "login"}`), route(`{"method": "GET", "path": "/", "who": "me"}`), route(`{"method": "GET", "path": "/a b", "who": "login"}`),
		route(`{"method": "GET", "path": "/a/{id}", "who": "owner", "example": "/a/{id}"}`),
		`{"login": {"path": "/login", "format": "json", "fields": {"u": "me", "p": "secret"}}}`, `{"login": {"path": "https://evil.example", "format": "json", "fields": {"u": "{user}", "p": "{password}"}}}`} {
		os.WriteFile(file, []byte(bad), 0o644)
		if _, _, err := Load(file); err == nil {
			t.Errorf("accepted %s", bad)
		}
	}
	link := filepath.Join(t.TempDir(), FileName)
	os.Symlink(file, link)
	if _, _, err := Load(link); err == nil {
		t.Error("read through a link")
	}
	if err := m.Save(link); err == nil {
		t.Error("wrote through a link")
	}
}

func TestInputs(t *testing.T) {
	// Path placeholders and a query example become inputs on their own.
	m := Map{}
	m.Add([]Route{{Method: "GET", Path: "/orders/{id}", Who: Owner, Example: "/orders/17?sort=date&q=tea"}})
	got := m.Routes[0].allInputs()
	want := "id:path q:query sort:query"
	if names(got) != want {
		t.Errorf("auto inputs: %q, want %q", names(got), want)
	}

	// A read-only run uses path, query, header and cookie, but a form or JSON body only on a reads-only route.
	r := Route{Method: "GET", Path: "/a/{id}", Who: Login, Inputs: []Input{
		{Name: "id", Place: "path"}, {Name: "q", Place: "query"}, {Name: "X-Region", Place: "header"},
		{Name: "sid", Place: "cookie"}, {Name: "note", Place: "form"}, {Name: "body", Place: "json"},
	}}
	if names(r.readInputs()) != "X-Region:header id:path q:query sid:cookie" {
		t.Errorf("read run: %q", names(r.readInputs()))
	}
	r.ReadsOnly = true
	if names(r.readInputs()) != "X-Region:header body:json id:path note:form q:query sid:cookie" {
		t.Errorf("reads_only run: %q", names(r.readInputs()))
	}

	// The map file carries inputs and reads_only, and checks them.
	file := filepath.Join(t.TempDir(), FileName)
	ok := `{"confirmed": true, "routes": [{"method": "POST", "path": "/search", "who": "login", "reads_only": true, "inputs": [{"name": "q", "place": "form", "example": "tea"}]}]}`
	os.WriteFile(file, []byte(ok), 0o644)
	loaded, _, err := Load(file)
	if err != nil || !loaded.Routes[0].ReadsOnly || loaded.Routes[0].Inputs[0].Name != "q" {
		t.Errorf("%+v %v", loaded, err)
	}
	route := func(s string) string {
		return `{"routes": [{"method": "GET", "path": "/a", "who": "login", "inputs": [` + s + `]}]}`
	}
	for _, bad := range []string{
		route(`{"name": "", "place": "query"}`),
		route(`{"name": "q", "place": "cooky"}`),
		route(`{"name": "a b", "place": "header"}`),
	} {
		os.WriteFile(file, []byte(bad), 0o644)
		if _, _, err := Load(file); err == nil {
			t.Errorf("accepted %s", bad)
		}
	}
}

func names(in []Input) string {
	var s []string
	for _, x := range in {
		s = append(s, x.Name+":"+x.Place)
	}
	slices.Sort(s)
	return strings.Join(s, " ")
}

func TestConcrete(t *testing.T) {
	for _, c := range []struct {
		path, example, wantPath, wantVals string
		ok                                bool
	}{
		{"/orders/{id}", "/orders/17", "/orders/17", "id=17", true},
		{"/u/{uid}/note/{nid}", "/u/5/note/9", "/u/5/note/9", "nid=9 uid=5", true},
		{"/health", "", "/health", "", true},
		{"/orders/{id}", "", "", "", false},
	} {
		r := Route{Method: "GET", Path: c.path, Example: c.example}
		path, vals, ok := r.Concrete()
		got := []string{}
		for k, v := range vals {
			got = append(got, k+"="+v)
		}
		slices.Sort(got)
		if ok != c.ok || (ok && (path != c.wantPath || strings.Join(got, " ") != c.wantVals)) {
			t.Errorf("%s / %s: %q %v %v", c.path, c.example, path, got, ok)
		}
	}
}

// TestChangeFields covers the optional result, webhook and flow fields for the change
// tests. Old maps without them still load, and malformed ones are refused.
func TestChangeFields(t *testing.T) {
	file := filepath.Join(t.TempDir(), FileName)
	good := `{"routes": [
		{"method": "POST", "path": "/profile/update", "who": "login", "body": {"name": "Ann"},
		 "result": {"path": "/profile", "field": "role"}},
		{"method": "POST", "path": "/webhook/pay", "who": "public",
		 "webhook": {"path": "/webhook/pay", "body": {"amount": 1}, "signature_header": "X-Signature"},
		 "result": {"path": "/webhook/status", "field": "status"}}],
	 "flows": [{"name": "checkout", "steps": [
		{"method": "POST", "path": "/cart/add", "body": {"item": "1"}},
		{"method": "POST", "path": "/checkout/pay"}],
	  "result": {"path": "/checkout/status", "text": "paid", "allowed": 0}}]}`
	os.WriteFile(file, []byte(good), 0o644)
	m, ok, err := Load(file)
	if !ok || err != nil {
		t.Fatalf("good map: %v %v", ok, err)
	}
	if m.Routes[0].Result == nil || m.Routes[0].Result.Field != "role" {
		t.Errorf("result not loaded: %+v", m.Routes[0])
	}
	if m.Routes[1].Webhook == nil || m.Routes[1].Webhook.SignatureHeader != "X-Signature" {
		t.Errorf("webhook not loaded: %+v", m.Routes[1])
	}
	if len(m.Flows) != 1 || m.Flows[0].Name != "checkout" || len(m.Flows[0].Steps) != 2 {
		t.Errorf("flow not loaded: %+v", m.Flows)
	}

	// A release-1 map, with none of the new fields, still loads.
	os.WriteFile(file, []byte(`{"routes": [{"method": "GET", "path": "/a", "who": "public"}]}`), 0o644)
	if _, ok, err := Load(file); !ok || err != nil {
		t.Errorf("old map failed: %v %v", ok, err)
	}

	route := func(s string) string { return `{"routes": [` + s + `]}` }
	for _, bad := range []string{
		// a result with no field or text to look for
		route(`{"method": "POST", "path": "/a", "who": "login", "result": {"path": "/b"}}`),
		// a result path that is not a path
		route(`{"method": "POST", "path": "/a", "who": "login", "result": {"path": "http://x/", "field": "role"}}`),
		// a webhook path that is not a path
		route(`{"method": "POST", "path": "/a", "who": "public", "webhook": {"path": "http://x/"}}`),
		// a flow without a name
		`{"flows": [{"steps": [{"method": "POST", "path": "/a"}, {"method": "POST", "path": "/c"}], "result": {"path": "/b", "field": "x"}}]}`,
		// a flow with no steps
		`{"flows": [{"name": "f", "steps": [], "result": {"path": "/b", "field": "x"}}]}`,
		// a flow step that would delete data
		`{"flows": [{"name": "f", "steps": [{"method": "POST", "path": "/c"}, {"method": "DELETE", "path": "/a"}], "result": {"path": "/b", "field": "x"}}]}`,
		// a flow result that cannot be read
		`{"flows": [{"name": "f", "steps": [{"method": "POST", "path": "/a"}, {"method": "POST", "path": "/c"}], "result": {"path": "/b"}}]}`,
		// an unknown field name is still refused
		route(`{"method": "POST", "path": "/a", "who": "login", "resalt": {"path": "/b"}}`),
	} {
		os.WriteFile(file, []byte(bad), 0o644)
		if _, _, err := Load(file); err == nil {
			t.Errorf("accepted %s", bad)
		}
	}
}

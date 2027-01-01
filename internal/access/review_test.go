package access

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"sqrt/internal/slow"
	"sqrt/packs"
)

// A check that is credited to the wrong route hides a problem, so each of these matters
// more than a missing check.
func TestChecksReachOnlyTheirRoutes(t *testing.T) {
	expect(t, "laravel group", find(t, map[string]string{
		"routes/web.php": "<?php\nuse Illuminate\\Support\\Facades\\Route;\nRoute::get('/export', [ExportController::class, 'all']);\nRoute::middleware('auth')->prefix('app')->group(function () {\n    Route::get('/bills', [BillController::class, 'index']);\n});\nRoute::get('/late', fn () => 1);\n",
	}), "GET /export unknown", "GET /app/bills login login", "GET /late unknown")

	expect(t, "express order", find(t, map[string]string{
		"app.js":    "const express = require('express')\nconst app = express()\napp.get('/export', exportAll)\napp.use(requireAuth)\napp.get('/bills', list)\n",
		"extra.js":  "const router = require('express').Router()\nrouter.get('/open', x)\nrouter.use(requireLogin)\nrouter.get('/closed', x)\n// TODO: requireAuth and check bill.userId === req.user.id\nrouter.get('/todo', show)\n",
		"c/one.js":  "exports.getOne = (req, res) => {\n  if (x.userId !== req.user.id) return\n}\n",
		"c/two.js":  "exports.getOne = (req, res) => {\n  res.json(all)\n}\n",
		"routes.js": "const express = require('express')\nconst two = require('./c/two')\nconst r = express.Router()\nconst app = r\napp.get('/two/:id', two.getOne)\napp.get('/some/:id', getOne)\n",
	}), "GET /export unknown", "GET /bills login login", "GET /open unknown", "GET /closed login login", "GET /todo login login", "GET /two/{id} owner", "GET /some/{id} owner")

	expect(t, "gin and chi groups", find(t, map[string]string{
		"gin.go": "package x\nimport \"github.com/gin-gonic/gin\"\nfunc a(r *gin.Engine) {\n\tr.GET(\"/open\", open)\n\tg := r.Group(\"/api\")\n\tg.Use(AuthMiddleware())\n\tg.GET(\"/closed\", closed)\n\tv := g.Group(\"/v2\")\n\tv.GET(\"/inner/:id\", inner)\n}\n",
		"chi.go": "package x\nimport \"github.com/go-chi/chi/v5\"\nfunc b(r chi.Router) {\n\tr.Route(\"/shop\", func(r chi.Router) {\n\t\tr.Use(requireAuth)\n\t\tr.Get(\"/mine\", mine)\n\t})\n\tr.Get(\"/free\", free)\n}\n",
	}), "GET /open unknown", "GET /api/closed login login", "GET /api/v2/inner/{id} owner login", "GET /shop/mine login login", "GET /free unknown")

	expect(t, "rails actions", find(t, map[string]string{
		"config/routes.rb":                          "Rails.application.routes.draw do\n  resources :posts, only: [:index, :show]\n  namespace :admin do\n    resources :posts, only: :show\n  end\n  resources :users, only: [] do\n    resources :notes, only: [:show]\n  end\nend\n",
		"app/controllers/posts_controller.rb":       "class PostsController < ApplicationController\n  before_action :authenticate_user!, except: [:show]\n  def index\n  end\n  def show\n  end\nend\n",
		"app/controllers/admin/posts_controller.rb": "class Admin::PostsController < ApplicationController\n  before_action :require_admin\n  def show\n  end\nend\n",
		"app/controllers/application_controller.rb": "class ApplicationController < ActionController::Base\nend\n",
	}), "GET /posts login login", "GET /posts/{id} owner", "GET /admin/posts/{id} admin login,admin", "GET /users/{user_id}/notes/{id} owner")

	expect(t, "django views of the same name", find(t, map[string]string{
		"site/urls.py":  "from django.urls import path, include\nurlpatterns = [path('shop/', include('shop.urls')), path('blog/', include('blog.urls')), path('api/', include(router.urls))]\nrouter.register('bills', BillViewSet)\n",
		"shop/urls.py":  "from django.urls import path, re_path\nfrom . import views\nurlpatterns = [\n    path('<int:pk>/', views.detail),\n    re_path(r'^old/(\\d+)/$', views.old),\n]\n",
		"shop/views.py": "from django.http import HttpResponse\n\ndef detail(request, pk):\n    return show(pk)\n",
		"blog/urls.py":  "from django.urls import path\nfrom . import views\nurlpatterns = [path('<int:pk>/', views.detail)]\n",
		"blog/views.py": "from django.http import HttpResponse\n\n@login_required\ndef detail(request, pk):\n    return Post.objects.get(pk=pk, author=request.user)\n",
	}), "GET /shop/{pk}/ owner", "GET /shop/old/{id}/ owner", "GET /blog/{pk}/ owner login,owner",
		"GET /api/bills/ unknown", "POST /api/bills/ unknown", "GET /api/bills/{pk}/ owner", "PUT /api/bills/{pk}/ owner", "DELETE /api/bills/{pk}/ owner")

	expect(t, "aspnet one-line methods", find(t, map[string]string{
		"C.cs":       "using Microsoft.AspNetCore.Mvc;\n[Route(\"bills\")]\npublic class C : ControllerBase\n{\n    [HttpGet(\"mine\")]\n    [Authorize]\n    public Bill[] Mine() => x;\n    [HttpGet(\"open\")]\n    public Bill[] Open() => y;\n}\n",
		"Program.cs": "var app = WebApplication.Create();\nvar api = app.MapGroup(\"/api\");\napi.MapGet(\"/things\", () => 1);\n",
	}), "GET /bills/mine login login", "GET /bills/open unknown", "GET /api/things unknown")
}

func TestPathsThroughSeveralFiles(t *testing.T) {
	expect(t, "express routers in routers", find(t, map[string]string{
		"app.ts":        "import express from 'express'\nimport api from './api'\nconst app = express()\napp.use('/api', api)\n",
		"api/index.ts":  "import { Router } from 'express'\nimport orders from './orders'\nconst router = Router()\nrouter.use('/orders', requireAuth, orders)\nexport default router\n",
		"api/orders.ts": "import { Router } from 'express'\nconst router = Router()\nrouter.get('/:id', show)\nrouter.route('/:id/notes').get(a).put(b).delete(c)\nexport default router\n",
		"web/client.ts": "import express from 'express'\nconst x = await api.get('/customers')\napi.post('/customers', { name })\n",
	}), "GET /api/orders/{id} owner login", "GET /api/orders/{id}/notes login login", "PUT /api/orders/{id}/notes login login", "DELETE /api/orders/{id}/notes login login")

	expect(t, "nestjs", find(t, map[string]string{
		"main.ts": "import { NestFactory } from '@nestjs/core'\nimport { X } from '@nestjs/common'\napp.setGlobalPrefix('api')\n",
		"c.ts":    "import { Controller, Get } from '@nestjs/common'\n@Controller('cats')\n@UseGuards(JwtAuthGuard)\nexport class CatsController {\n  @Get()\n  all() {}\n\n  @Public()\n  @Get(':id')\n  one(@Param('id') id: string) {\n    return this.cats.find(id)\n  }\n}\n",
	}), "GET /api/cats login login", "GET /api/cats/{id} owner")

	expect(t, "kotlin and odd spring paths", find(t, map[string]string{
		"A.kt": "import org.springframework.web.bind.annotation.*\n@RestController\n@RequestMapping(\"/k\")\nclass A {\n  @GetMapping([\"/x\"])\n  fun x() = 1\n\n  @GetMapping(produces = [\"application/json\"], value = [\"/y\"])\n  fun y() = 1\n}\n",
	}), "GET /k/x unknown", "GET /k/y unknown")
}

func TestWhatIsMissingIsNamed(t *testing.T) {
	dir := t.TempDir()
	for n, s := range map[string]string{
		"app.js": "const express = require('express')\nconst app = express()\napp.use('/shop', shopRouter)\napp.use('/gone', require('./gone'))\n",
		"a/r.js": "const r = require('express').Router()\nr.get('/', x)\n",
		"b/r.js": "const r = require('express').Router()\nr.get('/', x)\nrouter.get('/', y)\n",
		"c/r.js": "const router = require('express').Router()\nrouter.get('/', y)\n",
		"J.java": "import org.springframework.web.bind.annotation.*;\n@RestController\nclass J {\n  @GetMapping(Paths.BILLS)\n  void a() {}\n}\n",
	} {
		os.MkdirAll(filepath.Dir(filepath.Join(dir, n)), 0o755)
		os.WriteFile(filepath.Join(dir, n), []byte(s), 0o644)
	}
	_, _, notes, err := Find(context.Background(), dir, packs.Builtin, nil)
	all := strings.Join(notes, "\n")
	for _, want := range []string{"app.js:3", "app.js:4", "b/r.js is used", "GET / is in both", "J.java:4 is not plain text"} {
		if err != nil || !strings.Contains(all, want) {
			t.Errorf("no note about %q in:\n%s", want, all)
		}
	}
}

func TestGuesses(t *testing.T) {
	for _, tt := range []struct {
		path   string
		checks []string
		want   string
	}{
		{"/api/docs/{id}", []string{Login}, Owner}, {"/orders/{id}/status", []string{Login}, Login}, {"/assets/{id}", []string{Login}, Owner},
		{"/docs", nil, Public}, {"/login", nil, Public}, {"/docs", []string{Login}, Login}, {"/admin/x", nil, Admin}, {"/status/{id}", nil, Owner},
	} {
		if got := guess(Route{Method: "GET", Path: tt.path, Checks: tt.checks}); got != tt.want {
			t.Errorf("%s %v: %s, want %s", tt.path, tt.checks, got, tt.want)
		}
	}
	rs := complete([]Route{{Method: "GET", Path: "/orders/"}, {Method: "GET", Path: "/orders/{pk}/"}})
	if rs[1].List != "/orders/" {
		t.Errorf("the list keeps its final slash: %+v", rs[1])
	}
}

func TestLargeAppsAreQuick(t *testing.T) {
	dir := t.TempDir()
	var b strings.Builder
	b.WriteString("const app = require('express')()\n")
	for i := range 2000 {
		fmt.Fprintf(&b, "app.get('/r%d/:id', requireLogin, missing%d)\n", i, i)
	}
	os.WriteFile(filepath.Join(dir, "app.js"), []byte(b.String()), 0o644)
	for i := range 30 {
		os.WriteFile(filepath.Join(dir, fmt.Sprintf("m%d.js", i)), []byte(strings.Repeat("export function helper(a) {\n  return a.b.c(1, 'x')\n}\n", 1000)), 0o644)
	}
	start := time.Now()
	rs, _, _, err := Find(context.Background(), dir, packs.Builtin, nil)
	if d := time.Since(start); err != nil || len(rs) != 2000 || d > 20*slow.Factor*time.Second {
		t.Errorf("%d routes in %s, %v", len(rs), d, err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, _, _, err := Find(ctx, dir, packs.Builtin, nil); err == nil {
		t.Error("must stop")
	}
}

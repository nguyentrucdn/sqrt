package access

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// inputsOf returns "name:place name:place" for a route.
func inputsOf(got map[string]Route, key string) string { return names(got[key].Inputs) }

func TestInputsAreFoundInCode(t *testing.T) {
	for name, c := range map[string]struct {
		files map[string]string
		want  map[string]string
	}{
		"express": {map[string]string{
			"server.ts": `import express from 'express'
import * as utils from './lib/utils'
import { searchProducts } from './routes/search'
import { other, performRedirect } from './routes/redirect'
const app = express()
app.get('/search', utils.asyncHandler(searchProducts()))
app.get('/redirect', performRedirect())
app.get('/inline/:id', (req, res) => {
  const { page, size: n = 10, ...rest } = req.query
  res.send(req.query.sort + req.query['dir'] + req.params.id + req.headers['x-region'] + req.headers.authorization + req.cookies.theme + req.cookies.token)
})
app.get('/none', (req, res) => { res.send('ok' + req.body.nothing) })
app.post('/notes', (req, res) => {
  const { title } = req.body
  res.send(title + req.body.text + req.body.owner.name)
})
`,
			"routes/search.ts": `export function searchProducts () {
  return (req: Request, res: Response) => {
    const criteria: any = req.query.q === 'undefined' ? '' : req.query.q ?? ''
    db.query(criteria)
  }
}
export function unused () {
  return (req, res) => { res.send(req.query.hidden) }
}
`,
			"fixes/search.ts":    "export function searchProducts () {\n  return (req, res) => { res.send(req.query.wrong) }\n}\n",
			"routes/redirect.ts": "export function other () {}\nexport function performRedirect () {\n  return ({ query }: Request, res: Response) => {\n    const to = query.to as string\n    query.exec()\n    res.redirect(to)\n  }\n}\n",
		}, map[string]string{
			"GET /search": "q:query", "GET /redirect": "to:query", "GET /none": "", "POST /notes": "owner:json text:json title:json",
			"GET /inline/{id}": "dir:query page:query size:query sort:query theme:cookie x-region:header",
		}},
		"flask": {map[string]string{"app.py": `from flask import Flask, request
app = Flask(__name__)

@app.route('/search')
def search():
    return find(request.args.get('q', ''), request.args['page'], request.cookies.get('theme'), request.headers.get('X-Region'))

@app.route('/notes', methods=['POST'])
def notes():
    data = request.get_json()
    return save(request.form['title'], data.get('text'), request.json['tag'])
`}, map[string]string{"GET /search": "X-Region:header page:query q:query theme:cookie", "POST /notes": "tag:json text:json title:form"}},
		"fastapi": {map[string]string{"main.py": `from fastapi import FastAPI, Query
app = FastAPI()

@app.get('/items/{item_id}')
def items(item_id: int, q: str = Query(None), size: int = 10, sort: Optional[str] = None, db: Session = Depends(get_db)):
    return q
`}, map[string]string{"GET /items/{item_id}": "q:query size:query sort:query"}},
		"django": {map[string]string{
			"urls.py":  "from django.urls import path\nfrom . import views\nurlpatterns = [path('search/', views.search)]\n",
			"views.py": "def search(request):\n    return find(request.GET.get('q'), request.GET['page'], request.COOKIES.get('theme'))\n",
		}, map[string]string{"GET /search/": "page:query q:query theme:cookie"}},
		"spring": {map[string]string{"A.java": `import org.springframework.web.bind.annotation.*;
@RestController
public class A {
  @GetMapping("/search")
  public String search(@RequestParam String q, @RequestParam(defaultValue = "1") int page, @RequestParam(name = "sort", required = false) String s, @RequestHeader("X-Region") String r, @CookieValue("theme") String t) {
    return q;
  }

  @PostMapping("/notes")
  public String notes(@RequestParam("title") String title) {
    return title;
  }
}
`}, map[string]string{"GET /search": "X-Region:header page:query q:query sort:query theme:cookie", "POST /notes": "title:form"}},
		"rails": {map[string]string{
			"config/routes.rb":                     "Rails.application.routes.draw do\n  get '/search', to: 'search#index'\n  get '/orders/:id', to: 'search#show'\nend\n",
			"app/controllers/search_controller.rb": "class SearchController < ApplicationController\n  def index\n    render plain: params[:q] + params['page'] + cookies[:theme]\n  end\n\n  def show\n    render plain: params[:id] + params[:user][:name]\n  end\nend\n",
		}, map[string]string{"GET /search": "page:query q:query theme:cookie", "GET /orders/{id}": ""}},
		"laravel": {map[string]string{
			"routes/web.php": "<?php\nuse Illuminate\\Support\\Facades\\Route;\nRoute::get('/search', [SearchController::class, 'index']);\n",
			"app/Http/Controllers/SearchController.php": "<?php\nclass SearchController {\n  public function index(Request $request) {\n    return $request->query('q') . $request->input('page') . $request->sort . $request->header('X-Region') . $request->user();\n  }\n}\n",
		}, map[string]string{"GET /search": "X-Region:header page:query q:query sort:query"}},
		"aspnet": {map[string]string{"A.cs": `using Microsoft.AspNetCore.Mvc;
[ApiController]
[Route("api")]
public class A : ControllerBase {
  [HttpGet("search")]
  public string Search([FromQuery] string q, [FromQuery(Name = "page")] int p, [FromHeader(Name = "X-Region")] string r) {
    return Request.Query["sort"] + Request.Cookies["theme"];
  }
}
`}, map[string]string{"GET /api/search": "X-Region:header page:query q:query sort:query theme:cookie"}},
		"go": {map[string]string{"main.go": `package main

import "net/http"

func main() {
	http.HandleFunc("GET /search", search)
}

func search(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	use(q.Get("q"), r.URL.Query().Get("page"), r.FormValue("sort"), r.Header.Get("X-Region"))
}
`}, map[string]string{"GET /search": "X-Region:header page:query q:query sort:query"}},
		"nestjs": {map[string]string{"a.controller.ts": `import { Controller, Get, Query, Body, Post } from '@nestjs/common'
@Controller('items')
export class A {
  @Get('search')
  search(@Query('q') q: string, @Headers('x-region') r: string) {
    return q
  }

  @Post('notes')
  notes(@Body('title') title: string) {
    return title
  }
}
`}, map[string]string{"GET /items/search": "q:query x-region:header", "POST /items/notes": "title:json"}},
		"nextjs": {map[string]string{"app/api/search/route.ts": `export async function GET(request: Request) {
  const { searchParams } = new URL(request.url)
  return Response.json(find(searchParams.get('q')))
}
`}, map[string]string{"GET /api/search": "q:query"}},
	} {
		got := find(t, c.files)
		for route, want := range c.want {
			if _, ok := got[route]; !ok || inputsOf(got, route) != want {
				t.Errorf("%s: %s: %q, want %q (found: %v)", name, route, inputsOf(got, route), want, ok)
			}
		}
	}
}

const apiYAML = `openapi: 3.0.1
info:
  title: 'A: test'
paths:
  /users/{name}:
    parameters:
      - $ref: '#/components/parameters/Name'
    get:
      description: |
        Shows one user.
        parameters: not these
      parameters:
      - in: query
        name: sort   # how
        schema: {type: string, default: date}
      - name: page
        in: query
        required: false
        schema:
          type: integer
      - name: X-Region
        in: header
        example: "eu"
      - name: Authorization
        in: header
  /notes:
    post:
      requestBody:
        content:
          application/json:
            schema:
              $ref: '#/components/schemas/Note'
components:
  parameters:
    Name:
      name: name
      in: path
      required: true
      schema:
        type: string
        example: 'ann'
  schemas:
    Note:
      type: object
      properties:
        title:
          type: string
          example: hello
        loop:
          $ref: '#/components/schemas/Note'
`

func TestInputsAreFoundInOpenAPI(t *testing.T) {
	got := find(t, map[string]string{
		"openapi.yml": apiYAML,
		"swagger.json": `{"swagger": "2.0", "basePath": "/v1", "paths": {
			"/bills": {"post": {"parameters": [{"name": "b", "in": "body", "schema": {"properties": {"sum": {"type": "number"}}}}, {"name": "f", "in": "formData"}]},
			"get": {"parameters": [{"name": "q", "in": "query", "schema": {"enum": ["open", "paid"]}}]}}}}`,
	})
	for route, want := range map[string]string{
		"GET /users/{name}": "X-Region:header name:path page:query sort:query", "POST /notes": "loop:json title:json",
		"POST /v1/bills": "f:form sum:json", "GET /v1/bills": "q:query",
	} {
		if inputsOf(got, route) != want {
			t.Errorf("%s: %q, want %q", route, inputsOf(got, route), want)
		}
	}
	examples := map[string]string{}
	for _, r := range got {
		for _, in := range r.Inputs {
			examples[in.Name] = in.Example
		}
	}
	for n, want := range map[string]string{"name": "ann", "sort": "date", "page": "1", "X-Region": "eu", "title": "hello", "q": "open"} {
		if examples[n] != want {
			t.Errorf("example of %s: %q, want %q", n, examples[n], want)
		}
	}
	// A documented example fills the path, but it is not claimed to be user A's item.
	r := got["GET /users/{name}"]
	if path, vals, ok := r.Concrete(); !ok || path != "/users/ann" || vals["name"] != "ann" || r.Example != "" {
		t.Errorf("%q %v %v %+v", path, vals, ok, r)
	}
}

func TestYAMLThatIsNotUnderstood(t *testing.T) {
	for _, s := range []string{"", "a", "- - -", "a:\n\tb: 1", "&x a: *x", "? a\n: b", "a: [1, {b: 2}", "a: |", "a:\n - b:\n   c", strings.Repeat("a:\n ", 9000), strings.Repeat("[", 9000)} {
		parseYAML(s) // must neither stop nor take long
	}
	got := find(t, map[string]string{"openapi.yaml": "openapi: 3.0.0\npaths:\n  /a:\n    get:\n      parameters: *shared\n"})
	if r, ok := got["GET /a"]; !ok || len(r.Inputs) != 0 {
		t.Errorf("%+v", got)
	}
}

// Inputs reach a map that was made by an older version, and never replace what the user wrote.
func TestInputsJoinAnExistingMap(t *testing.T) {
	m := Map{Routes: []Route{{Method: "GET", Path: "/a", Who: Login}, {Method: "GET", Path: "/b", Who: Login, Inputs: []Input{{Name: "mine", Place: "query"}}}}}
	added := m.Add([]Route{{Method: "GET", Path: "/a", Inputs: []Input{{Name: "q", Place: "query"}}}, {Method: "GET", Path: "/b", Inputs: []Input{{Name: "q", Place: "query"}}}})
	if added != 0 || names(m.Routes[0].Inputs) != "q:query" || names(m.Routes[1].Inputs) != "mine:query" || m.Routes[0].Who != Login {
		t.Errorf("%d %+v", added, m.Routes)
	}
	file := filepath.Join(t.TempDir(), FileName)
	if err := m.Save(file); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(file); !strings.Contains(string(b), `"q"`) {
		t.Error("the inputs were not saved")
	}
}

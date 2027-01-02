package main

import (
	"errors"
	"regexp"
	"strings"
)

// Go has no database in its standard library, so this small stand-in reads the WHERE part
// of a query: text, numbers, columns, =, AND, OR and brackets. Like a real database, it
// knows nothing about where the query came from.

type row map[string]string

var products = []row{{"name": "tea", "price": "4", "hidden": "0"}, {"name": "secret tea", "price": "9", "hidden": "1"}}

var (
	errQuery = errors.New("syntax error")
	token    = regexp.MustCompile(`^\s*('(?:[^']|'')*'|\w+|[=()?])`)
)

type query struct {
	words []string
	args  []string
	row   row
}

func find(rows []row, where string, args ...string) ([]row, error) {
	var words []string
	for where = strings.TrimSpace(where); where != ""; where = strings.TrimSpace(where) {
		m := token.FindStringSubmatch(where)
		if m == nil {
			return nil, errQuery
		}
		words = append(words, m[1])
		where = strings.TrimSpace(where)[len(m[1]):]
	}
	found := []row{}
	for _, r := range rows {
		q := &query{words, args, r}
		ok, err := q.or()
		if err != nil || len(q.words) > 0 {
			return nil, errQuery
		}
		if ok {
			found = append(found, r)
		}
	}
	return found, nil
}

func (q *query) next() string {
	if len(q.words) == 0 {
		return ""
	}
	w := q.words[0]
	q.words = q.words[1:]
	return w
}

func (q *query) at(word string) bool {
	if len(q.words) > 0 && strings.EqualFold(q.words[0], word) {
		q.next()
		return true
	}
	return false
}

func (q *query) or() (bool, error) {
	ok, err := q.and()
	for err == nil && q.at("OR") {
		var more bool
		more, err = q.and()
		ok = ok || more
	}
	return ok, err
}

func (q *query) and() (bool, error) {
	ok, err := q.compare()
	for err == nil && q.at("AND") {
		var more bool
		more, err = q.compare()
		ok = ok && more
	}
	return ok, err
}

func (q *query) compare() (bool, error) {
	if q.at("(") {
		ok, err := q.or()
		if err == nil && !q.at(")") {
			err = errQuery
		}
		return ok, err
	}
	left, err := q.value()
	if err != nil || !q.at("=") {
		return false, errQuery
	}
	right, err := q.value()
	return left == right, err
}

func (q *query) value() (string, error) {
	w := q.next()
	column, known := q.row[w]
	switch {
	case w == "?" && len(q.args) > 0:
		v := q.args[0]
		q.args = q.args[1:]
		return v, nil
	case strings.HasPrefix(w, "'"):
		return strings.ReplaceAll(w[1:len(w)-1], "''", "'"), nil
	case known:
		return column, nil
	case w != "" && strings.Trim(w, "0123456789") == "":
		return w, nil
	}
	return "", errQuery
}

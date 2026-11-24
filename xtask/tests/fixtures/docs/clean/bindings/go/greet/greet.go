// Package greet is a fixture.
package greet

// Thing is a type.
type Thing struct{ b int }

// Hello says hello.
func Hello() {}

// Bye says bye.
func Bye() {}

// Name is a method.
func (t *Thing) Name() string { return "" }

func hidden() {}

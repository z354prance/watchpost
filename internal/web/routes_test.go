package web

import "testing"

// Registering conflicting patterns panics at startup; catch that here.
func TestRoutesRegister(t *testing.T) {
	defer func() {
		if r := recover(); r != nil {
			t.Fatalf("route registration panicked: %v", r)
		}
	}()
	(&App{}).Handler()
}

// Every page template must parse together with the shared layout.
func TestTemplatesParse(t *testing.T) {
	if err := (&App{}).loadTemplates(); err != nil {
		t.Fatal(err)
	}
}

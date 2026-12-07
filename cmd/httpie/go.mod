module github.com/phuslu/chrometls/cmd/httpie

go 1.27.0

require (
	github.com/phuslu/chrometls v0.0.0
	golang.org/x/net v0.50.0
)

require github.com/ebitengine/purego v0.11.3 // indirect

replace github.com/phuslu/chrometls => ../..

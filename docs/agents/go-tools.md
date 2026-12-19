# Go tools, not shell scripts

Read this before you write a program that would have been a shell script:
a check, a report, a generator, or a helper that a make target or a
workflow runs. Write it in Go. `tools/checkdeps` (#479) is the model.

## Where it goes

Put it in `tools/<name>/` as `package main`, in the main module, with no
`go.mod` of its own. A `tools/*/go.mod` pins a third-party tool, such as
`tools/buf`; your tool is not one of those. Use the standard library. Give
it a make target that runs it with `go run`:

```make
check-deps:
	go run ./tools/checkdeps
```

`make check` already builds, vets, tests and lints every package of the
main module, so the tool is checked without more work.

To run another program, give `exec.Command` the program and a list of
arguments, so that no shell parses them:

```go
out, err := exec.Command("go", "mod", "edit", "-json", "-modfile="+path).Output()
```

## Output and exit status

Print the result to stdout and the errors to stderr, with `fmt`. Keep
`main` one line, and put the work in `run`, which tests can call:

```go
func main() { os.Exit(run(os.Args[1:], os.Stdout, os.Stderr, time.Now())) }
```

The exit status:

- 0: the check passed.
- 1: the check found something, such as a pin behind upstream.
- 2: the tool could not check, such as a bad flag or an upstream it could
  not read. 2 wins over 1.

The `flag` package already exits 2 on a bad flag. `make lint` (forbidigo)
rejects `log.Fatal` and `log.Printf` here too, so return an error to `run`
instead.

`go run` and `make` do not pass the exit status on: `go run` turns 2
into 1, and `make` turns any failure into 2. A workflow that acts on the
status builds the tool and runs the binary:

```sh
go build -o "$RUNNER_TEMP/checkdeps" ./tools/checkdeps
"$RUNNER_TEMP/checkdeps" || status=$?
```

## It reads; its caller writes

A tool that reads from GitHub or another upstream only reads. When its
result must go somewhere, such as an issue, the workflow that runs it does
that with `gh` (#480). Then a test of the tool can never change anything
outside the machine.

## Tests

- No network: an `httptest` server serves saved copies of real upstream
  answers from `testdata/`.
- No real clock: pass the time into `run`, as above, and fix it in tests.
- One test reads the real repository files that the tool parses, so a
  rename (of `FIRECRACKER_VERSION`, for example) fails `go test`.

## Where shell stays

Shell stays only where another program runs a file by its path:
Buildroot's `os/board/common/post-build.sh` and `post-image.sh`, the git
hooks in `scripts/hooks/`, and `guest/rootfs/debian/customize.sh`. Keep
these to a few lines, and call a Go tool for anything with logic.

The older scripts in `scripts/` and `tests/` stay shell until an issue of
their own converts one. A small fix to one of them stays in shell.

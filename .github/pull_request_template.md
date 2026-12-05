## What

<!-- One sentence: what does this PR do? -->

## Why

<!-- Why is this change needed? Link issues if applicable. -->

## Test plan

<!-- How did you verify this works? -->

## Checklist

- [ ] `go build ./...` passes
- [ ] `go vet ./...` passes
- [ ] `go test ./...` passes
- [ ] `make ci` passes
- [ ] New tools added to their group's `Register*Tools` function with a `Category` from `tools.Categories`, and the count in `mcpserver/catalog_test.go` updated
- [ ] Store interface updated if new methods added

#!/bin/sh
# Runs inside the builder image (Debian bookworm, glibc 2.36; built from
# buildsrc/builder.Dockerfile): builds each Go program of GO_TOOLS with
# CGO_ENABLED=1 against glibc, so it resolves names through glibc — over
# TCP in the edge's sandbox (RES_OPTIONS=use-vc, CC-40). A release binary
# built without cgo would send its lookups over UDP, which the sandbox
# refuses: AIBoMGen's releases are, so it is built here from its tag too.
#
# Args: <arch> <out dir>. Sources are cloned once into /work/src at the
# pinned tag and checked against the pinned commit; a program with a
# patches/<name>-otdots.patch is built from a clean checkout with it applied
# (AIBoMGen: Hugging Face's SHA-256 of the weight files as hashes, CC-133).
set -eu
arch="$1"; out="$2"
case "$arch" in
  amd64) cc=gcc ;;
  arm64) cc=aarch64-linux-gnu-gcc ;;
  *) echo "go-tools: unknown arch $arch" >&2; exit 1 ;;
esac
export CGO_ENABLED=1 GOOS=linux GOARCH="$arch" CC="$cc" GOFLAGS=-trimpath GOTOOLCHAIN=auto
mkdir -p "$out" /work/src
echo "$GO_TOOLS" | while IFS='|' read -r name repo tag commit pkg ldflags; do
  [ -n "$name" ] || continue
  src="/work/src/$name-$tag"
  if [ ! -d "$src" ]; then
    git clone -q -c advice.detachedHead=false --depth 1 --branch "$tag" "$repo" "$src"
  fi
  got="$(git -C "$src" rev-parse HEAD)"
  if [ "$got" != "$commit" ]; then
    echo "go-tools: $name $tag is commit $got, pinned $commit" >&2; exit 1
  fi
  git -C "$src" checkout -q -- . && git -C "$src" clean -qfd
  if [ -f "/buildsrc/patches/$name-otdots.patch" ]; then
    git -C "$src" apply "/buildsrc/patches/$name-otdots.patch"
  fi
  echo "go-tools: $name $tag ($arch)"
  (cd "$src" && go build -buildvcs=false -ldflags "-s -w $ldflags" -o "$out/$name" "$pkg")
  cp "$src/LICENSE" "$out/$name.LICENSE"
done

# The connector's own git client (buildsrc/fetch), the same way.
echo "go-tools: otdots-fetch ($arch)"
(cd /buildsrc/fetch && go build -buildvcs=false -ldflags "-s -w" -o "$out/otdots-fetch" .)

# Every Go module linked into each program, with its licence: one file per
# program (LICENSES/go-<program>.txt), so the package stays small in files.
modcache="$(go env GOMODCACHE)"
encode() { # module path → the module cache's case encoding (A → !a)
  printf '%s' "$1" | sed 's/[A-Z]/!&/g' | tr 'A-Z' 'a-z'
}
for bin in "$out"/*; do
  case "$bin" in *.LICENSE|*.txt) continue ;; esac
  name="$(basename "$bin")"
  list="$out/go-$name.txt"
  echo "Go modules linked into $name, each with its licence text." > "$list"
  go version -m "$bin" | awk '$1=="dep"||$1=="=>"{print $2, $3}' | while read -r mod ver; do
    dir="$modcache/$(encode "$mod")@$ver"
    printf '\n==== %s %s ====\n' "$mod" "$ver" >> "$list"
    found=0
    for f in "$dir"/LICENSE* "$dir"/LICENCE* "$dir"/COPYING* "$dir"/NOTICE* "$dir"/license* "$dir"/License*; do
      [ -f "$f" ] || continue
      printf -- '-- %s --\n' "$(basename "$f")" >> "$list"; cat "$f" >> "$list"; found=1
    done
    [ "$found" = 1 ] || echo "(no licence file in the module; see https://pkg.go.dev/$mod@$ver?tab=licenses)" >> "$list"
  done
done

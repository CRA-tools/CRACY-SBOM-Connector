#!/usr/bin/env bash
# Builds the SBOM connector's bundled tools for one architecture into tools/
# and their licences into LICENSES/third-party/. `otconn package` runs it
# once per architecture (OTCONN_ARCH, or the first argument).
#
# Needs: docker (no sudo), curl, sha256sum, zip-capable python3. Everything
# downloaded is pinned (buildsrc/versions.env) and checked; it is cached in
# ~/.cache/otdots-sbom-connector (OTDOTS_SBOM_CACHE), so a second run takes
# seconds.
#
#   tools/syft, grype           Anchore's programs, cgo against glibc (CC-40)
#   tools/otdots-fetch          the connector's git client (buildsrc/fetch)
#   tools/aibomgen-cli          AIBoMGen (patched), cgo, from its tag
#   tools/jre/                  Eclipse Temurin JRE 17 (Augmentor, scansible)
#   tools/python/               CPython 3.13 with scansible and its packages
#   tools/bin/python3           the Augmentor's `python3`
#   tools/uv                    uv, glibc build: resolves a pyproject.toml-only
#                               repository's packages (CC-132)
#   tools/augmentor/            SBOM-Augmentor (patched) and its data
#   tools/scansible/            DependencyPatternMatcher, cache, the
#                               Ansible collections (one zip: 23 000 files)
#                               and the adapter (src/sbom/otdots_scansible.py)
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
arch="${1:-${OTCONN_ARCH:-}}"
case "$arch" in
  amd64) jre_arch=x64; py_arch=x86_64; plat=x86_64-manylinux_2_28 ;;
  arm64) jre_arch=aarch64; py_arch=aarch64; plat=aarch64-manylinux_2_28 ;;
  *) echo "build.sh: give the architecture: amd64 or arm64" >&2; exit 2 ;;
esac
# shellcheck source=buildsrc/versions.env
. "$here/buildsrc/versions.env"
cache="${OTDOTS_SBOM_CACHE:-$HOME/.cache/otdots-sbom-connector}"
tools="$here/tools"
lic="$here/LICENSES/third-party"
mkdir -p "$cache"/{dl,go,sbt,jars,uv}
case "$(uname -m)" in x86_64) host_uv=x86_64 ;; aarch64) host_uv=aarch64 ;; *) echo "build.sh: unsupported build machine" >&2; exit 2 ;; esac
host_arch=amd64; [ "$host_uv" = aarch64 ] && host_arch=arm64

say() { echo "build.sh [$arch]: $*"; }

fetch() { # url file sha256: once into the cache, checked
  local url="$1" file="$2" sum="$3"
  if [ ! -f "$cache/dl/$file" ] || ! echo "$sum  $cache/dl/$file" | sha256sum -c --quiet - 2>/dev/null; then
    curl -fsSL -o "$cache/dl/$file.part" "$url"
    mv "$cache/dl/$file.part" "$cache/dl/$file"
  fi
  echo "$sum  $cache/dl/$file" | sha256sum -c --quiet -
}

checkout() { # repo commit dir: a clean tree at commit (cached)
  local url="$1" commit="$2" dir="$3"
  if [ -d "$dir/.git" ] && [ "$(git -C "$dir" rev-parse HEAD 2>/dev/null)" = "$commit" ]; then
    git -C "$dir" checkout -q -- . && git -C "$dir" clean -qfdx; return
  fi
  rm -rf "$dir"; git init -q "$dir"
  git -C "$dir" fetch -q --depth 1 "$url" "$commit"
  git -C "$dir" -c advice.detachedHead=false checkout -q FETCH_HEAD
}

sbt_assembly() { # dir
  docker run --rm --user "$(id -u):$(id -g)" -e HOME=/cache \
    -v "$cache/sbt:/cache" -v "$1:/src" -w /src "$SBT_IMAGE" \
    sbt -batch -Dsbt.global.base=/cache/global -Dsbt.ivy.home=/cache/ivy \
      -Dsbt.boot.directory=/cache/boot -Dsbt.coursier.home=/cache/coursier \
      clean assembly
}

rm -rf "$tools" "$lic"
mkdir -p "$tools"/{bin,augmentor/scripts,augmentor/data,scansible/cache} "$lic"

# --- Go programs ------------------------------------------------------------
if ! docker image inspect otdots-sbom-builder:1 >/dev/null 2>&1; then
  say "builder image"
  docker build -q -t otdots-sbom-builder:1 --build-arg GO_IMAGE="$GO_IMAGE" \
    -f "$here/buildsrc/builder.Dockerfile" "$here/buildsrc" >/dev/null
fi
gout="$cache/go/out-$arch"; rm -rf "$gout"; mkdir -p "$gout"
say "Go programs (syft, grype, aibomgen-cli, otdots-fetch)"
docker run --rm --user "$(id -u):$(id -g)" -e HOME=/tmp \
  -e GOMODCACHE=/cache/mod -e GOCACHE=/cache/build -e GOPATH=/cache/gopath \
  -e GO_TOOLS="$GO_TOOLS" \
  -v "$cache/go:/cache" -v "$cache/go:/work" -v "$here/buildsrc:/buildsrc:ro" -v "$gout:/out" \
  otdots-sbom-builder:1 sh /buildsrc/go-tools.sh "$arch" /out
for p in syft grype aibomgen-cli otdots-fetch; do install -m 0755 "$gout/$p" "$tools/$p"; done
for p in syft grype aibomgen-cli; do cp "$gout/$p.LICENSE" "$lic/$p-LICENSE"; done
for p in syft grype aibomgen-cli otdots-fetch; do cp "$gout/go-$p.txt" "$lic/go-$p.txt"; done

# --- JRE ----------------------------------------------------------------------
say "JRE $JRE_VERSION"
jre_file="OpenJDK17U-jre_${jre_arch}_linux_hotspot_${JRE_VERSION}.tar.gz"
fetch "https://github.com/adoptium/temurin17-binaries/releases/download/$JRE_TAG/$jre_file" "$jre_file" "$(eval echo "\$JRE_SHA256_$arch")"
tmp="$(mktemp -d)"; trap 'rm -rf "$tmp"' EXIT
mkdir "$tmp/jre"; tar -xzf "$cache/dl/$jre_file" -C "$tmp/jre" --strip-components=1
cp -rL "$tmp/jre" "$tools/jre"   # the package holds no symbolic links

# --- Python -------------------------------------------------------------------
say "CPython $PYTHON_VERSION and scansible's packages"
uv_file="uv-$host_uv-unknown-linux-gnu.tar.gz"
fetch "https://github.com/astral-sh/uv/releases/download/$UV_VERSION/$uv_file" "$uv_file" "$(eval echo "\$UV_SHA256_$host_arch")"
mkdir -p "$cache/uvbin"; tar -xzf "$cache/dl/$uv_file" -C "$cache/uvbin"
uv="$cache/uvbin/uv-$host_uv-unknown-linux-gnu/uv"
# The target's own uv ships in the package (src/sbom/pyresolve.py), with its licences.
tuv_file="uv-$py_arch-unknown-linux-gnu.tar.gz"
fetch "https://github.com/astral-sh/uv/releases/download/$UV_VERSION/$tuv_file" "$tuv_file" "$(eval echo "\$UV_SHA256_$arch")"
tar -xzf "$cache/dl/$tuv_file" -C "$tmp" "uv-$py_arch-unknown-linux-gnu/uv"
install -m 0755 "$tmp/uv-$py_arch-unknown-linux-gnu/uv" "$tools/uv"
fetch "https://raw.githubusercontent.com/astral-sh/uv/$UV_VERSION/LICENSE-APACHE" "uv-$UV_VERSION-LICENSE-APACHE" "$UV_LICENSE_APACHE_SHA256"
fetch "https://raw.githubusercontent.com/astral-sh/uv/$UV_VERSION/LICENSE-MIT" "uv-$UV_VERSION-LICENSE-MIT" "$UV_LICENSE_MIT_SHA256"
cp "$cache/dl/uv-$UV_VERSION-LICENSE-APACHE" "$lic/uv-LICENSE-APACHE"
cp "$cache/dl/uv-$UV_VERSION-LICENSE-MIT" "$lic/uv-LICENSE-MIT"
export UV_CACHE_DIR="$cache/uv" UV_NO_CONFIG=1 UV_PYTHON_DOWNLOADS=automatic
pyhome="$cache/py-$py_arch"
UV_PYTHON_INSTALL_DIR="$pyhome" "$uv" python install -q "cpython-$PYTHON_VERSION-linux-$py_arch-gnu"
pysrc="$(find "$pyhome" -maxdepth 1 -type d -name "cpython-$PYTHON_VERSION-linux-$py_arch-gnu" | head -1)"
cp -rL "$pysrc" "$tools/python"
py_lib="$tools/python/lib/python3.13"
rm -rf "$py_lib"/{test,idlelib,tkinter,turtledemo,ensurepip,lib2to3,site-packages/*} \
  "$py_lib"/config-3.13-* "$tools/python/include" "$tools/python/share" \
  "$tools/python/lib"/libpython3.13.so "$tools/python/lib"/*.a "$tools/python/lib/pkgconfig" \
  "$tools/python/lib/tcl"* "$tools/python/lib/tk"* "$tools/python/lib/itcl"* "$tools/python/lib/thread"*
rm -f "$py_lib"/lib-dynload/_tkinter*.so
find "$tools/python/bin" -type f ! -name python3.13 -delete
find "$tools/python" -name __pycache__ -type d -prune -exec rm -rf {} +
printf '#!/bin/sh\nexec "${0%%/*}/../python/bin/python3.13" "$@"\n' > "$tools/bin/python3"
chmod 0755 "$tools/bin/python3"

# scansible's dependencies, wheels for the target platform only; the pins
# with no CPython 3.13 wheel (PURE_SDISTS) are built once as pure Python.
host_py="$(UV_PYTHON_INSTALL_DIR="$cache/py-$host_uv" "$uv" python find --managed-python "$PYTHON_VERSION" 2>/dev/null || true)"
if [ -z "$host_py" ]; then
  UV_PYTHON_INSTALL_DIR="$cache/py-$host_uv" "$uv" python install -q "cpython-$PYTHON_VERSION-linux-$host_uv-gnu"
  host_py="$(UV_PYTHON_INSTALL_DIR="$cache/py-$host_uv" "$uv" python find --managed-python "$PYTHON_VERSION")"
fi
checkout "$SCANSIBLE_REPO" "$SCANSIBLE_COMMIT" "$cache/scansible-src"
(cd "$cache/scansible-src" && "$uv" export -q --frozen --no-dev --no-emit-project --no-hashes -o "$cache/scansible-req.txt")
wheels="$cache/wheels"; mkdir -p "$wheels"
echo "$PURE_SDISTS" | while IFS='|' read -r name ver url sum; do
  [ -n "$name" ] || continue
  if ! ls "$wheels"/${name}-${ver}-py3-none-any.whl >/dev/null 2>&1; then
    say "$name $ver, pure Python"
    file="${url##*/}"
    fetch "$url" "$file" "$sum"
    rm -rf "$tmp/pure"; mkdir "$tmp/pure"
    CC=/bin/false "$uv" build -q --wheel --python "$host_py" -o "$tmp/pure" "$cache/dl/$file" 2>/dev/null
    for w in "$tmp/pure"/*.whl; do
      case "$w" in *-py3-none-any.whl) mv "$w" "$wheels/" ;; *) "$host_py" -I "$here/buildsrc/retag_pure.py" "$w" "$wheels" >/dev/null ;; esac
    done
    ls "$wheels"/${name}-${ver}-py3-none-any.whl >/dev/null 2>&1 || { echo "build.sh: $name $ver did not build as pure Python: $(ls "$wheels")" >&2; exit 1; }
  fi
done
site="$py_lib/site-packages"
"$uv" pip install -q --target "$site" --python-platform "$plat" --python-version 3.13 \
  --only-binary :all: --find-links "$wheels" -r "$cache/scansible-req.txt"
"$uv" pip install -q --target "$site" --python-platform "$plat" --python-version 3.13 --no-deps "$cache/scansible-src"
# The Ansible collections are 23 000 files, over the package's file limit:
# they travel as one zip, unpacked by the connector on first use.
if [ -d "$site/ansible_collections" ]; then
  (cd "$site" && "$host_py" -I -c 'import shutil; shutil.make_archive("coll", "zip", ".", "ansible_collections")' && mv coll.zip "$tools/scansible/ansible_collections.zip")
  rm -rf "$site/ansible_collections"
fi
rm -rf "$site/bin"
find "$tools/python" -name __pycache__ -type d -prune -exec rm -rf {} +

# --- Java analysers (architecture-independent, cached by commit and patch) ---
psum="$(sha256sum "$here/buildsrc/patches/augmentor-otdots.patch" | cut -c1-16)"
aug_jar="$cache/jars/augmentor-${AUGMENTOR_COMMIT:0:12}-$psum.jar"
if [ ! -f "$aug_jar" ]; then
  say "SBOM-Augmentor (sbt, first build only)"
  checkout "$AUGMENTOR_REPO" "$AUGMENTOR_COMMIT" "$cache/augmentor-src"
  git -C "$cache/augmentor-src" apply "$here/buildsrc/patches/augmentor-otdots.patch"
  sbt_assembly "$cache/augmentor-src"
  cp "$cache/augmentor-src/$AUGMENTOR_JAR" "$aug_jar"
fi
[ -d "$cache/augmentor-src" ] || checkout "$AUGMENTOR_REPO" "$AUGMENTOR_COMMIT" "$cache/augmentor-src"
dpm_jar="$cache/jars/dpm-${SCANSIBLE_COMMIT:0:12}.jar"
if [ ! -f "$dpm_jar" ]; then
  say "DependencyPatternMatcher (sbt, first build only)"
  sbt_assembly "$cache/scansible-src/DependencyPatternMatcher"
  cp "$cache/scansible-src/DependencyPatternMatcher/$DPM_JAR" "$dpm_jar"
  git -C "$cache/scansible-src" clean -qfdx
fi
cp "$aug_jar" "$tools/augmentor/sbom-augmentor.jar"
cp "$cache/augmentor-src/scripts/inspect_wheel.py" "$tools/augmentor/scripts/"
"$host_py" -I -c 'import json,sys; json.dump(sorted(sys.stdlib_module_names), open(sys.argv[1], "w"))' "$tools/augmentor/data/python-stdlib.json"
cp "$dpm_jar" "$tools/scansible/DependencyPatternMatcher.jar"
cp "$cache/scansible-src/cache/collection_content.json" "$tools/scansible/cache/"
cp "$here/src/sbom/otdots_scansible.py" "$tools/scansible/"

# --- Licences -----------------------------------------------------------------
cp "$cache/augmentor-src/LICENSE" "$lic/sbom-augmentor-LICENSE"
cp "$here/buildsrc/patches/augmentor-otdots.patch" "$lic/sbom-augmentor-otdots.patch"
cp "$here/buildsrc/patches/aibomgen-cli-otdots.patch" "$lic/aibomgen-cli-otdots.patch"
cp "$cache/scansible-src/LICENSE" "$lic/scansible-LICENSE"
[ -f "$cache/scansible-src/LICENSE.GPLv3.0.txt" ] && cp "$cache/scansible-src/LICENSE.GPLv3.0.txt" "$lic/scansible-LICENSE.GPLv3.0.txt"
cp "$py_lib/LICENSE.txt" "$lic/cpython-LICENSE.txt"
cp -r "$tools/jre/legal" "$lic/temurin-jre-legal" 2>/dev/null || true
cp "$tools/jre/NOTICE" "$lic/temurin-jre-NOTICE" 2>/dev/null || true
cat > "$lic/SOURCES" <<SRC
Third-party software in this package, where it comes from and its licence.
The connector's own code is AGPL-3.0 (LICENSE); the contract SDK and the
sample it was started from are MIT-0 (LICENSES/otconn-sample.txt).

Syft $(echo "$GO_TOOLS" | awk -F'|' '$1=="syft"{print $3" @ "$4" "$2}')  Apache-2.0: syft-LICENSE; Go modules: go-syft.txt
Grype $(echo "$GO_TOOLS" | awk -F'|' '$1=="grype"{print $3" @ "$4" "$2}')  Apache-2.0: grype-LICENSE; Go modules: go-grype.txt
AIBoMGen $(echo "$GO_TOOLS" | awk -F'|' '$1=="aibomgen-cli"{print $3" @ "$4" "$2}'), patched: aibomgen-cli-otdots.patch; aibomgen-cli-LICENSE; Go modules: go-aibomgen-cli.txt
otdots-fetch $FETCH_VERSION  this repository, buildsrc/fetch (AGPL-3.0); Go modules (go-git): go-otdots-fetch.txt
SBOM-Augmentor $AUGMENTOR_REPO @ $AUGMENTOR_COMMIT, patched: sbom-augmentor-otdots.patch; sbom-augmentor-LICENSE
scansible $SCANSIBLE_REPO @ $SCANSIBLE_COMMIT  scansible-LICENSE*; its Python packages each carry their licence in tools/python/lib/python3.13/site-packages/*.dist-info/; the Ansible collections in tools/scansible/ansible_collections.zip each carry their own
Eclipse Temurin JRE $JRE_VERSION  https://adoptium.net  GPLv2 with the Classpath Exception: temurin-jre-legal/ (and tools/jre/legal/)
CPython $PYTHON_VERSION (python-build-standalone via uv $UV_VERSION)  PSF licence: cpython-LICENSE.txt
uv $UV_VERSION  https://github.com/astral-sh/uv  Apache-2.0 or MIT: uv-LICENSE-APACHE, uv-LICENSE-MIT
SRC

{
  echo "arch $arch"
  echo "$GO_TOOLS" | awk -F'|' 'NF>3{print $1, $3, $4}'
  echo "otdots-fetch $FETCH_VERSION"
  echo "jre $JRE_VERSION"; echo "python $PYTHON_VERSION"
  echo "augmentor $AUGMENTOR_COMMIT $psum"; echo "scansible $SCANSIBLE_COMMIT"
} > "$tools/VERSIONS"

links="$(find "$tools" "$lic" -type l | head -5)"
[ -z "$links" ] || { echo "build.sh: symbolic links left: $links" >&2; exit 1; }
say "done: $(find "$here" -path "$here/.git" -prune -o -path "$here/tests" -prune -o -type f -print | wc -l) files, $(du -sh "$tools" | cut -f1) of tools"

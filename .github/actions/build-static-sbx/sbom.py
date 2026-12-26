"""Write the software bill of materials (SBOM) of a built `sbx`, and hold it to what the build did.

    sbom.py write --binary FILE --messages FILE --target TRIPLE [--engines FILE] --output FILE
    sbom.py check --binary FILE --messages FILE --target TRIPLE --sbom FILE

`write` describes what the repository, its lockfiles and its toolchains say goes into the binary.
`check` reads the file back and compares it with records `write` does not draw its list from: the
packages cargo says it compiled, the files rustc says it read, the objects the linker says it kept,
and the bytes of the binary. A crate, an embedded file or a linked library that one side knows and
the other does not is an error.

No such record exists for what others compiled: the inside of the two engines and of Rust's standard
library. They are listed from what nixpkgs and the toolchain describe, and the SBOM says so: their
dependencies are of unknown completeness, and a library of an engine is one its link may have kept.
The link of the two helpers is not recorded either. What is compared for them is their crates and
the compilers that signed them. A program an engine holds a copy of is one the bytes show: they say
how many there are, and not which.

`write` reads one thing in the record of the linker: whether it kept the C code that Rust's standard
library carries, and which compiler signed that code. For that component, what `check` compares with
is the bytes of the binary, where the same compiler has to have signed.

The format is CycloneDX 1.6. The SBOM names no vulnerability: what is known of one changes after the
release, and the list of components does not.

Only the standard library is used, so nothing has to be installed to run this.
"""

import argparse
import collections
import datetime
import glob
import hashlib
import json
import os
import re
import subprocess
import sys
import tomllib
import urllib.parse
import uuid

ROOT = os.path.realpath(os.path.join(os.path.dirname(__file__), "../../.."))

# The files of `src/` and `assets/` that are sbx's own and reach the binary beside its Rust sources.
# Any other file the compiler reads must have a component: a new one stops the build until it is
# either listed here, as sbx's own work, or described as someone else's.
OWN_FILES = {
    "assets/sbx-dark.png",
    "assets/sbx.png",
    "src/sandbox/audio_sitecustomize.py",
    "src/web/assets/app.css",
    "src/web/assets/app.js",
    "src/web/assets/catalogue.json",
    "src/web/assets/index.html",
    "src/web/assets/mark.svg",
}

# The files of `src/` that are someone else's work. A font states its version in a table this script
# does not decode, so the version is written here beside the hash of the file it was read from: a
# replaced file no longer matches, and the build stops until the version is read again.
THIRD_PARTY_FILES = {
    "src/web/assets/fonts/instrument-sans.woff2": {
        "name": "Instrument Sans",
        "version": "1.000",
        "license": "OFL-1.1",
        "url": "https://github.com/Instrument/instrument-sans",
        "sha256": "2ee17598a98d8a59e4df8152d015bec9ab8e4d5672cc0ab42bef806b568e3971",
    },
    "src/web/assets/fonts/jetbrains-mono.woff2": {
        "name": "JetBrains Mono",
        "version": "2.211",
        "license": "OFL-1.1",
        "url": "https://github.com/JetBrains/JetBrainsMono",
        "sha256": "18be452724bfdc236c074ca94a249a7f41a86752c7d04ab258ce9ed5651f6a7e",
    },
}

# The packages that link a C library they build, each with the reference of that library.
# `check` reads the same fact from cargo's own report, so a second such package stops the build.
C_LIBRARIES = {"aws-lc-sys": "aws_lc"}

# The files zig links, each with the reference of the component that describes it. `cargo-zigbuild`
# leaves out the copies of the C library and of the unwinder that Rust ships.
LINKED_BY_ZIG = {
    "crt1.o": "musl",
    "libc.a": "musl",
    "libzigc.a": "libzigc",
    "libunwind.a": "libunwind",
    "libcompiler_rt.a": "compiler-rt",
}

# What sbx and each of its two helpers link, whatever their crates.
FROM_THE_TOOLCHAINS = ["rust-std", *sorted(set(LINKED_BY_ZIG.values()))]

# The part of LLVM's compiler-rt that Rust ships compiled, in the archive of `compiler_builtins`.
# Zig's runtime of the same name is another library.
RUST_COMPILER_RT = "rust-std/compiler-rt"

# The property of a program an embedded one holds a copy of. Its value is the name of that one.
COPIED_INTO = "sbx:copied-into"

# What a first launch fetches from nixpkgs: outside the binary, and named because a cage runs on it.
# `src/sbom_coverage.rs` holds this list to `src/sandbox/fhs.rs`.
FETCHED_ON_FIRST_LAUNCH = [
    "bashInteractive",
    "cacert",
    "coreutils",
    "curl",
    "fd",
    "findutils",
    "gawk",
    "git",
    "glibc",
    "glibcLocales",
    "gnugrep",
    "gnused",
    "jq",
    "less",
    "mise",
    "nix",
    "nix-ld",
    "ripgrep",
    "socat",
    "stdenv.cc.cc.lib",
    "tzdata",
    "which",
    "yq-go",
    "zlib",
]


class Refused(Exception):
    """A fact this script needs is missing, or is not the one it expects."""


def run(*command, cwd=ROOT):
    # What a command prints is read below, so it speaks one language.
    env = {**os.environ, "LC_ALL": "C"}
    done = subprocess.run(command, cwd=cwd, env=env, capture_output=True, text=True)
    if done.returncode != 0:
        raise Refused(f"`{' '.join(command)}` failed: {done.stderr.strip()}")
    return done.stdout


def read(path):
    with open(path, "rb") as file:
        return file.read()


def digest(data, algorithm="sha256"):
    return hashlib.new(algorithm, data).hexdigest()


def first(pattern, text, what):
    """The first group of `pattern` in `text`, or a refusal naming `what` could not be read."""
    found = re.search(pattern, text, re.MULTILINE)
    if not found:
        raise Refused(f"{what} was not found")
    return found.group(1)


# --- What the build recorded -----------------------------------------------------------------------


# A row of the linker's map: two addresses, a size, an alignment, and the section of an object,
# which is a file or the member of an archive.
MAP_ROW = re.compile(
    r"^ *[0-9a-f]+ +[0-9a-f]+ +[0-9a-f]+ +[0-9]+ {9}([^\s<].*?)(?:\(([^()]+)\))?:\(",
    re.MULTILINE,
)


class Build:
    """What cargo, rustc and the linker wrote down while they built the binary."""

    def __init__(self, messages, target):
        self.target = target
        self.linked = set()
        self.compiled = set()
        self.c_libraries = {}
        self.kept = {}
        self.out_dir = None
        finished = False
        with open(messages, encoding="utf-8") as lines:
            for message in (json.loads(line) for line in lines if line.startswith("{")):
                reason = message["reason"]
                if reason == "compiler-artifact":
                    self._artifact(message)
                elif reason == "build-script-executed":
                    self._build_script(message)
                elif reason == "compiler-message":
                    self._link_map(message)
                elif reason == "build-finished":
                    finished = message["success"]
        if not finished:
            raise Refused(f"{messages} does not record a build that finished")
        if self.out_dir is None:
            raise Refused(f"{messages} does not record the build script of sbx")
        if not self.kept:
            raise Refused(f"{messages} does not record what the linker kept: it holds no link map")

    def _artifact(self, message):
        package = package_of(message["package_id"])
        self.compiled.add(package)
        # What runs during the build (macros, build scripts and what they use) is compiled for the
        # machine that builds, in a directory that does not name the target.
        if any(f"/{self.target}/release/" in name for name in message["filenames"]):
            self.linked.add(package)

    def _build_script(self, message):
        name, _ = package_of(message["package_id"])
        if message["linked_libs"]:
            self.c_libraries[name] = message["out_dir"]
        if name == "sbx":
            self.out_dir = message["out_dir"]

    def _link_map(self, message):
        """The objects of the binary, from the map zig prints and rustc reports as a message."""
        name, _ = package_of(message["package_id"])
        if name == "sbx" and "bin" in message["target"]["kind"]:
            for path, member in MAP_ROW.findall(message["message"]["message"]):
                self.kept.setdefault(path, set()).add(member or os.path.basename(path))

    def from_toolchains(self):
        """The references of what the linker kept from the toolchains, and the files nothing names.

        A file is told by the directory it is in as much as by its name: Rust and zig each ship a
        `libc.a`, and only zig's is described.
        """
        parts, unknown = set(), set()
        for path, objects in self.kept.items():
            name, not_rust = os.path.basename(path), not_from_rustc(objects)
            if f"/lib/rustlib/{self.target}/lib/" in path:
                parts.add("rust-std")
                if not_rust and name.startswith("libcompiler_builtins-"):
                    parts.add(RUST_COMPILER_RT)
                elif not_rust:
                    unknown.add(path)
            elif f"/{self.target}/release/" in path:
                crates = {crate.replace("-", "_") for crate in C_LIBRARIES}
                if not_rust and re.sub(r"^lib|-[0-9a-f]+\.rlib$", "", name) not in crates:
                    unknown.add(path)
            elif re.search(r"(^|/)o/[0-9a-f]{32}/[^/]+$", path) and name in LINKED_BY_ZIG:
                parts.add(LINKED_BY_ZIG[name])
            else:
                unknown.add(path)
        return parts, unknown

    def helper_crates(self):
        """The crates compiled into the helpers, a build of its own that `build.rs` runs."""
        built = f"{self.out_dir}/proc-shim-target/{self.target}/release"
        rlibs = glob.glob(f"{glob.escape(built)}/**/*.rlib", recursive=True)
        return {re.sub(r"^lib|-[0-9a-f]+\.rlib$", "", os.path.basename(path)) for path in rlibs}


def package_of(package_id):
    """The name and version in a cargo package id, `<source>#<name>@<version>`.

    The name is left out when it is the last part of the source, as it is for a path.
    """
    source, _, rest = package_id.partition("#")
    name, at, version = rest.rpartition("@")
    return (name, version) if at else (os.path.basename(source), rest)


def not_from_rustc(objects):
    """The `objects` rustc did not compile: it names its own `*.rcgu.o`."""
    return {name for name in objects if not name.endswith(".rcgu.o")}


def files_compiled_in(binary):
    """The files rustc and the build script read, from the `.d` file cargo writes beside `binary`."""
    line = read(f"{binary}.d").decode().splitlines()[0]
    names = re.split(r"(?<!\\) ", line.split(": ", 1)[1])
    return [name.replace("\\ ", " ") for name in names]


def signatures_in(section):
    return set(re.findall(r"^\s*\[\s*[0-9a-f]+\]\s+(.+?)\s*$", section, re.MULTILINE))


def compilers_of(path):
    """What the compilers and the linker signed in the `.comment` section of the ELF file `path`."""
    return signatures_in(run("readelf", "-p", ".comment", path))


def compilers_of_members(archive, members):
    """What the compilers signed in the `members` of `archive`."""
    signed = set()
    for part in run("readelf", "-p", ".comment", archive).split("\nFile: ")[1:]:
        name, _, section = part.partition("\n")
        if name.removeprefix(f"{archive}(").removesuffix(")") in members:
            signed |= signatures_in(section)
    return signed


def elf_files_in(data):
    """The offsets of the ELF files inside `data`, itself left out."""
    headers = (b"\x7fELF" + bytes([size, order, 1]) for size in (1, 2) for order in (1, 2))
    return sorted(m.start() for h in headers for m in re.finditer(re.escape(h), data) if m.start())


# --- The description -------------------------------------------------------------------------------


def component(kind, ref, name, version=None, **fields):
    """A component, with what is not known of it written down as a property."""
    made = {"type": kind, "bom-ref": ref, "name": name}
    if version:
        made["version"] = version
    licenses = fields.pop("licenses", None)
    if licenses:
        made["licenses"] = licenses
    properties = fields.pop("properties", [])
    unknown = [what for what, known in (("version", version), ("license", licenses)) if not known]
    properties = properties + [prop("sbx:unknown", what) for what in unknown]
    made.update({key: value for key, value in fields.items() if value})
    if properties:
        made["properties"] = properties
    return made


def prop(name, value):
    return {"name": name, "value": value}


def expression(text):
    """A license expression, with the `/` older manifests write for `OR`."""
    return [{"expression": re.sub(r"\s*/\s*", " OR ", text), "acknowledgement": "declared"}]


def sha256_of(data):
    return [{"alg": "SHA-256", "content": digest(data)}]


def link(kind, url):
    return [{"type": kind, "url": url}] if url else []


class Sbom:
    """The components and the edges between them, gathered one source at a time."""

    def __init__(self):
        self.components = []
        self.edges = {}
        self.completeness = {}

    def add(self, made, needs=(), known="unknown"):
        """Add `made`, what it needs, and whether that list is `complete`, `incomplete` or neither."""
        self.components.append(made)
        self.describe(made["bom-ref"], needs, known)

    def describe(self, ref, needs=(), known="unknown"):
        self.edges[ref] = sorted(set(needs))
        self.completeness.setdefault(known, []).append(ref)


def cargo_graph(manifest, target, features, edges):
    """The packages of `cargo tree`, each with the packages it depends on."""
    command = ["cargo", "tree", "--locked", "--manifest-path", manifest, "--target", target]
    if features:
        command += ["--features", ",".join(features)]
    graph, path = {}, []
    for line in run(*command, "-e", edges, "--prefix", "depth", "--format", "|{p}").splitlines():
        depth, _, package = line.partition("|")
        if not depth.isdigit():
            continue
        name, version = package.split(" ")[:2]
        package = (name, version.removeprefix("v"))
        del path[int(depth) :]
        if path:
            graph[path[-1]].add(package)
        graph.setdefault(package, set())
        path.append(package)
    return graph


def manifests(manifest):
    """The manifest of every package the lockfile beside `manifest` names, and its checksum."""
    described = json.loads(
        run("cargo", "metadata", "--locked", "--format-version", "1", "--manifest-path", manifest)
    )
    lock = tomllib.loads(read(os.path.join(os.path.dirname(manifest), "Cargo.lock")).decode())
    sums = {(p["name"], p["version"]): p.get("checksum") for p in lock["package"]}
    return {
        (p["name"], p["version"]): p | {"checksum": sums.get((p["name"], p["version"]))}
        for p in described["packages"]
    }


def crate(package, manifest, scope, prefix=""):
    name, version = package
    purl = f"pkg:cargo/{name}@{version}"
    return component(
        "library",
        prefix + purl,
        name,
        version,
        scope=scope,
        licenses=expression(manifest["license"]) if manifest.get("license") else None,
        description=(manifest.get("description") or "").strip(),
        authors=[{"name": author} for author in manifest.get("authors", [])],
        hashes=[{"alg": "SHA-256", "content": manifest["checksum"]}] if manifest["checksum"] else [],
        purl=purl,
        externalReferences=link("vcs", manifest.get("repository"))
        + link("website", manifest.get("homepage")),
    )


def ref_of(package):
    return f"pkg:cargo/{package[0]}@{package[1]}"


def add_crates(sbom, target, features):
    """sbx's crates: those linked are `required`, those that only take part in the build `excluded`."""
    manifest = os.path.join(ROOT, "Cargo.toml")
    known = manifests(manifest)
    linked = cargo_graph(manifest, target, features, "normal,no-proc-macro")
    everything = cargo_graph(manifest, target, features, "normal,build")
    root = next(package for package in linked if package[0] == "sbx")
    for package in sorted(everything):
        if package == root:
            continue
        needs = [ref_of(other) for other in everything[package]]
        if package[0] in C_LIBRARIES:
            needs.append(C_LIBRARIES[package[0]])
        scope = "required" if package in linked else "excluded"
        sbom.add(crate(package, known[package], scope), needs, "complete")
    return known[root], [ref_of(package) for package in everything[root]]


def add_aws_lc(sbom, build):
    """The C library `aws-lc-sys` builds, and the third-party code its own tree carries."""
    known = manifests(os.path.join(ROOT, "Cargo.toml"))
    manifest = next(known[package] for package in known if package[0] == "aws-lc-sys")
    tree = os.path.join(os.path.dirname(manifest["manifest_path"]), "aws-lc")
    header = read(f"{tree}/include/openssl/base.h").decode()
    version = first(r'AWSLC_VERSION_NUMBER_STRING "([^"]+)"', header, "the version of AWS-LC")
    archives = glob.glob(f"{glob.escape(build.c_libraries['aws-lc-sys'])}/**/*.a", recursive=True)
    if not archives:
        raise Refused("the archive aws-lc-sys built was not found")
    objects = "".join(run("ar", "t", archive) for archive in archives)
    parts = []
    for name in sorted(os.listdir(f"{tree}/third_party")):
        if os.path.isdir(f"{tree}/third_party/{name}"):
            # The entropy source is left out by `.cargo/config.toml`; the archive says whether it is.
            absent = name == "jitterentropy" and name not in objects
            scope = "excluded" if absent else "required"
            parts.append(component("library", f"aws_lc/{name}", name, scope=scope))
    sbom.add(
        component(
            "library",
            "aws_lc",
            "AWS-LC",
            version,
            scope="required",
            licenses=expression(manifest["license"]),
            description="The C library aws-lc-sys carries, builds and links.",
            purl=f"pkg:github/aws/aws-lc@v{version}",
            components=parts,
        ),
        [part["bom-ref"] for part in parts],
    )
    for part in parts:
        sbom.describe(part["bom-ref"])


def add_rust_std(sbom, build):
    """Rust's standard library, shipped compiled with the toolchain, and what is inside it."""
    rustc = run("rustc", "-vV")
    version = first(r"^release: (\S+)$", rustc, "the version of rustc")
    commit = first(r"^commit-hash: ([0-9a-f]{40})$", rustc, "the commit of rustc")
    rustlib = os.path.join(run("rustc", "--print", "sysroot").strip(), "lib/rustlib")
    compiled = {
        re.sub(r"^lib|-[0-9a-f]+\.rlib$", "", os.path.basename(path))
        for path in glob.glob(f"{glob.escape(rustlib)}/{build.target}/lib/*.rlib")
    }
    lock_file = f"{rustlib}/src/rust/library/Cargo.lock"
    if not os.path.exists(lock_file):
        raise Refused(f"{lock_file} is missing: the toolchain needs its `rust-src` component")
    lock = {p["name"]: p for p in tomllib.loads(read(lock_file).decode())["package"]}
    inside, waiting = {}, ["std"]
    while waiting:
        name = waiting.pop().split(" ")[0]
        if name not in inside and name.replace("-", "_") in compiled:
            inside[name] = lock[name]
            waiting += lock[name].get("dependencies", [])
    # The packages with a source come from crates.io; the others are the standard library itself.
    parts = [
        component(
            "library",
            f"rust-std/pkg:cargo/{name}@{package['version']}",
            name,
            package["version"],
            scope="required",
            hashes=[{"alg": "SHA-256", "content": package["checksum"]}],
            purl=f"pkg:cargo/{name}@{package['version']}",
        )
        for name, package in sorted(inside.items())
        if "source" in package
    ]
    if not parts:
        raise Refused(f"no crate of the standard library was found for {build.target}")
    parts += rust_compiler_rt(build, rustc, version)
    sbom.add(
        component(
            "library",
            "rust-std",
            "rust-std",
            version,
            scope="required",
            licenses=expression("MIT OR Apache-2.0"),
            description="The Rust standard library, linked from the toolchain.",
            purl=f"pkg:github/rust-lang/rust@{version}",
            externalReferences=link("vcs", "https://github.com/rust-lang/rust"),
            properties=[prop("sbx:commit", commit)],
            components=parts,
        ),
        [part["bom-ref"] for part in parts],
    )
    for part in parts:
        sbom.describe(part["bom-ref"])


def rust_compiler_rt(build, rustc, version):
    """The part of LLVM's compiler-rt that Rust ships compiled, where the linker kept some of it."""
    # Built from the sources of LLVM the compiler itself is built from.
    llvm = first(r"^LLVM version: (\S+)$", rustc, "the version of rustc's LLVM")
    for path, objects in build.kept.items():
        members = not_from_rustc(objects)
        if members and os.path.basename(path).startswith("libcompiler_builtins-"):
            compilers = sorted(compilers_of_members(path, members))
            yield component(
                "library",
                RUST_COMPILER_RT,
                "compiler-rt",
                llvm,
                scope="required",
                licenses=expression("Apache-2.0 WITH LLVM-exception"),
                description="What Rust's standard library carries of LLVM's compiler-rt, compiled.",
                purl=f"pkg:generic/compiler-rt@{llvm}",
                properties=[
                    prop("sbx:shipped-by", f"rust {version}"),
                    *(prop("sbx:compiled-by", one) for one in compilers),
                ],
            )


def add_zig_runtime(sbom):
    """What zig links into a static binary: two C libraries, the unwinder, the compiler runtime."""
    version = run("zig", "version").strip()
    library = first(r'\.?"?lib_dir"?\s*[=:]\s*"([^"]+)"', run("zig", "env"), "the library of zig")
    musl = first(
        r'VERSION "([^"]+)"',
        read(f"{library}/libc/musl/src/internal/version.h").decode(),
        "the version of musl",
    )
    llvm = first(r"clang version (\S+)", run("zig", "cc", "--version"), "the version of clang")
    shipped = [prop("sbx:shipped-by", f"zig {version}")]
    for name, its_version, license_id, purl in (
        ("musl", musl, "MIT", f"pkg:generic/musl@{musl}"),
        ("libunwind", llvm, "Apache-2.0 WITH LLVM-exception", f"pkg:generic/libunwind@{llvm}"),
        # The C functions zig writes itself, linked beside musl.
        ("libzigc", version, "MIT", f"pkg:generic/zig@{version}#lib/c"),
        ("compiler-rt", version, "MIT", f"pkg:generic/zig@{version}#lib/compiler_rt"),
    ):
        sbom.add(
            component(
                "library",
                name,
                name,
                its_version,
                scope="required",
                licenses=expression(license_id),
                purl=purl,
                properties=shipped,
            )
        )


def add_mise_plugin(sbom):
    """The `mise/` tree, and the two projects its `NOTICE` says it derives from."""
    tree = os.path.join(ROOT, "mise")
    notice = read(f"{tree}/NOTICE").decode()
    upstreams = []
    for entry in re.split(r"^\d+\. ", notice, flags=re.M)[1:]:
        version = re.search(r"Version:\s+\S+@(\S+)", entry)
        source = first(r"Source:\s+(\S+)", entry, "a source in mise/NOTICE")
        upstreams.append(
            component(
                "library",
                f"mise-plugin/{entry.split()[0]}",
                entry.split()[0],
                version and version.group(1),
                licenses=expression("MIT" if "MIT License" in entry else "Apache-2.0"),
                externalReferences=link("vcs", source),
            )
        )
    if len(upstreams) != 2:
        raise Refused(f"mise/NOTICE names {len(upstreams)} projects, and the plugin derives from 2")
    files = []
    for directory, _, names in os.walk(tree):
        for name in names:
            path = os.path.join(directory, name)
            relative = os.path.relpath(path, ROOT)
            files.append(
                {"type": "file", "bom-ref": relative, "name": relative, "hashes": sha256_of(read(path))}
            )
    files.sort(key=lambda file: file["name"])
    sbom.add(
        component(
            "library",
            "mise-plugin",
            "mise plugin nix",
            plugin_version(f"{tree}/metadata.lua"),
            scope="required",
            licenses=expression("Apache-2.0 AND MIT"),
            description="The mise backend sbx embeds, derived from two projects.",
            pedigree={"ancestors": upstreams},
            components=files,
        )
    )


def plugin_version(metadata):
    return first(r'version\s*=\s*"([^"]+)"', read(metadata).decode(), "the version of the mise plugin")


def add_helpers(sbom, build):
    """The two small programs of `proc-shim/`, built apart and embedded."""
    manifest = os.path.join(ROOT, "proc-shim/Cargo.toml")
    known = manifests(manifest)
    graph = cargo_graph(manifest, build.target, [], "normal")
    root = next(package for package in graph if package[0] == "sbx-proc-shim")
    programs = sorted(target["name"] for target in known[root]["targets"] if "bin" in target["kind"])
    for name in programs:
        data = read(f"{build.out_dir}/{name}.bin")
        parts = [
            crate(package, known[package], "required", prefix=f"{name}/")
            for package in sorted(graph)
            if package != root
        ]
        sbom.add(
            component(
                "application",
                name,
                name,
                root[1],
                scope="required",
                licenses=expression(known[root]["license"]),
                description="A helper sbx embeds and starts beside a cage.",
                hashes=sha256_of(data),
                components=parts,
            ),
            [part["bom-ref"] for part in parts] + FROM_THE_TOOLCHAINS,
        )
        for part in parts:
            needs = graph[part["name"], part["version"]]
            sbom.describe(part["bom-ref"], [f"{name}/{ref_of(p)}" for p in needs], "complete")
    return programs


def add_files(sbom):
    """The files of someone else's making that sbx embeds as they are."""
    for path, about in THIRD_PARTY_FILES.items():
        data = read(os.path.join(ROOT, path))
        if digest(data) != about["sha256"]:
            raise Refused(f"{path} is not the file whose version is known: read it again, with its hash")
        sbom.add(
            component(
                "file",
                path,
                about["name"],
                about["version"],
                scope="required",
                licenses=expression(about["license"]),
                hashes=sha256_of(data),
                externalReferences=link("vcs", about["url"]),
                properties=[prop("bsi:component:filename", os.path.basename(path))],
            ),
            known="complete",
        )


def add_engines(sbom, build, engines):
    """The `nix` and `bwrap` programs sbx embeds, and the libraries their static links draw from."""
    described = set()
    refs = []
    for name, engine in sorted(engines.items()):
        data = read(f"{build.out_dir}/bundled_{name}.bin")
        embedded = os.path.realpath(os.environ[f"SBX_BUNDLED_{name.upper()}"])
        if embedded != f"{engine['out']}/bin/{name}":
            raise Refused(f"the {name} embedded is {embedded}, where nixpkgs describes {engine['out']}")
        if len(engine["components"]) < 2:
            raise Refused(f"nixpkgs describes no library {name} is built from")
        for package in engine["components"] + [engine["libc"], engine["compiler"]]:
            if package["drv"] in described:
                continue
            described.add(package["drv"])
            root = package["drv"] == engine["root"]
            sbom.add(
                nix_package(package, engine, data if root else None),
                engine_needs(package, engine, root or package["drv"] in engine["copied"]),
            )
        refs.append(engine["root"])
    return refs


def engine_needs(package, engine, linked):
    if package["drv"] in (engine["libc"]["drv"], engine["compiler"]["drv"]):
        return []
    # The standard environment gives every link its C library and its compiler's runtime.
    return package["inputs"] + ([engine["libc"]["drv"], engine["compiler"]["drv"]] if linked else [])


def nix_package(package, engine, program):
    """A package of nixpkgs. `program` is the bytes embedded, for the engine itself."""
    name, version = package["name"], package["version"]
    licenses = [
        {"license": {"id": one["spdx"]} if one["spdx"] else {"name": one["name"]}}
        for one in package["licenses"]
    ]
    holder = next(one["name"] for one in engine["components"] if one["drv"] == engine["root"])
    copied = package["drv"] in engine["copied"]
    description = "" if program else "A library the engine's static link can draw from."
    if copied:
        description = f"A program {holder} holds a copy of."
    if package["drv"] == engine["compiler"]["drv"]:
        # The compiler itself stays out of what it links: only its runtime libraries can enter.
        name = "gcc runtime libraries"
        licenses = expression("GPL-3.0-or-later WITH GCC-exception-3.1")
    purl = None
    if version:
        purl = f"pkg:generic/{urllib.parse.quote(name)}@{urllib.parse.quote(version)}"
        if package["sources"]:
            purl += f"?download_url={urllib.parse.quote(package['sources'][0], safe='')}"
    return component(
        "application" if program or copied else "library",
        package["drv"],
        name,
        version,
        licenses=licenses,
        description=description,
        scope="required" if program or copied else None,
        hashes=sha256_of(program) if program else [],
        purl=purl,
        externalReferences=link("website", package["homepage"]),
        properties=(
            [prop(COPIED_INTO, holder)] if copied
            else [] if program
            else [prop("sbx:linked", "possible")]
        ),
    )


def add_fetched(sbom):
    """What a first launch fetches: outside the delivery, so `optional`, and of no fixed version."""
    for name in FETCHED_ON_FIRST_LAUNCH:
        sbom.add(
            component(
                "application",
                f"nixpkgs/{name}",
                name,
                scope="optional",
                description="Fetched from nixpkgs by the first launch, and not in the binary.",
            )
        )
    return [f"nixpkgs/{name}" for name in FETCHED_ON_FIRST_LAUNCH]


def write(options):
    build = Build(options.messages, options.target)
    engines = json.loads(read(options.engines)) if options.engines else {}
    features = [f"bundled-{name}" for name in sorted(engines)]
    sbom = Sbom()
    manifest, needs = add_crates(sbom, options.target, features)
    add_aws_lc(sbom, build)
    add_rust_std(sbom, build)
    add_zig_runtime(sbom)
    add_mise_plugin(sbom)
    helpers = add_helpers(sbom, build)
    add_files(sbom)
    needs += add_engines(sbom, build, engines) + add_fetched(sbom) + helpers
    needs += [*FROM_THE_TOOLCHAINS, "mise-plugin", *THIRD_PARTY_FILES]
    sbom.describe("sbx", needs, "incomplete")

    binary = read(options.binary)
    clang = first(r"(clang version \S+)", run("zig", "cc", "--version"), "the version of clang")
    linker = first(r"(LLD \S+)", run("zig", "ld.lld", "--version"), "the version of the linker")
    rustc = first(r"^rustc (.+)$", run("rustc", "--version"), "the version of rustc")
    document = {
        "$schema": "http://cyclonedx.org/schema/bom-1.6.schema.json",
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        # Drawn from the binary: two builds of the same bytes carry the same number.
        "serialNumber": f"urn:uuid:{uuid.uuid5(uuid.NAMESPACE_URL, digest(binary))}",
        "version": 1,
        "metadata": {
            "timestamp": datetime.datetime.now(datetime.UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "lifecycles": [{"phase": "build"}],
            "manufacturer": {"name": "sbx", "url": [manifest["repository"]]},
            "component": component(
                "application",
                "sbx",
                "sbx",
                manifest["version"],
                licenses=expression(manifest["license"]),
                description=manifest["description"],
                hashes=[
                    {"alg": "SHA-256", "content": digest(binary)},
                    {"alg": "SHA-512", "content": digest(binary, "sha512")},
                ],
                externalReferences=link("vcs", manifest["repository"]),
                properties=[
                    prop("bsi:component:filename", os.path.basename(options.binary)),
                    prop("bsi:component:executable", "executable"),
                    prop("bsi:component:archive", "no archive"),
                    prop("bsi:component:structured", "unstructured"),
                ],
            ),
            "properties": [
                prop("sbx:build:target", options.target),
                prop("sbx:build:features", ",".join(features)),
                prop("sbx:build:compiler", f"rustc version {rustc}"),
                prop("sbx:build:compiler", clang),
                prop("sbx:build:compiler", f"Linker: {linker}"),
            ],
        },
        "components": sbom.components,
        "dependencies": [{"ref": ref, "dependsOn": on} for ref, on in sorted(sbom.edges.items())],
        "compositions": [
            {"aggregate": known, "dependencies": sorted(refs)}
            for known, refs in sorted(sbom.completeness.items())
        ],
    }
    with open(options.output, "w", encoding="utf-8") as file:
        json.dump(document, file, indent=2, ensure_ascii=False)
        file.write("\n")
    print(f"{options.output}: {len(list(walk(document['components'])))} components")


# --- The check -------------------------------------------------------------------------------------


def walk(components):
    """Every component, those nested in another included."""
    for one in components:
        yield one
        yield from walk(one.get("components", []))


def values(holder, name):
    return [p["value"] for p in holder.get("properties", []) if p["name"] == name]


def crates_in(components, scope):
    return {
        (one["name"], one.get("version"))
        for one in components
        if one.get("purl", "").startswith("pkg:cargo/") and one.get("scope") == scope
    }


def differences(what, declared, built):
    """Both ways two sets can disagree, each named."""
    for name in sorted(built - declared, key=str):
        yield f"{what}: {shown(name)} is in the build and not in the SBOM"
    for name in sorted(declared - built, key=str):
        yield f"{what}: {shown(name)} is in the SBOM and not in the build"


def shown(name):
    return " ".join(map(str, name)) if isinstance(name, tuple) else str(name)


def check_crates(document, build):
    top = document["components"]
    root = document["metadata"]["component"]
    linked = crates_in(top, "required") | {(root["name"], root["version"])}
    yield from differences("linked crates", linked, build.linked)
    yield from differences("build crates", crates_in(top, "excluded"), build.compiled - build.linked)
    helpers = [one for one in top if one["name"] in ("sbx-proc-shim", "sbx-cgroup-leaf")]
    if len(helpers) != 2:
        yield f"helpers: the SBOM names {len(helpers)}, where sbx embeds 2"
    for helper in helpers:
        names = {
            name.replace("-", "_") for name, _ in crates_in(helper.get("components", []), "required")
        }
        yield from differences(f"crates of {helper['name']}", names, build.helper_crates())


def check_c_libraries(document, build):
    refs = {one["bom-ref"] for one in walk(document["components"])}
    declared = {name for name, ref in C_LIBRARIES.items() if ref in refs}
    yield from differences("crates linking a C library", declared, set(build.c_libraries))


def check_toolchains(document, build):
    """What the toolchains link has a component where the linker kept it, and only there."""
    refs = {one["bom-ref"] for one in walk(document["components"])}
    kept, unknown = build.from_toolchains()
    for path in sorted(unknown):
        yield f"toolchains: {path} is linked, and nothing says what it is"
    declared = refs & {*FROM_THE_TOOLCHAINS, RUST_COMPILER_RT}
    yield from differences("toolchains", declared, kept)


def check_files(document, binary, files, root):
    """Every file compiled in is sbx's own or has a component, and every embedded one is found.

    So is every program one of those files holds a copy of.
    """
    declared = {
        entry["content"]: one["name"]
        for one in walk(document["components"])
        if one["type"] == "file" or one["type"] == "application"
        for entry in one.get("hashes", [])
        if entry["alg"] == "SHA-256"
    }
    embedded, ranges = set(), []
    for path in files:
        relative = os.path.relpath(path, root)
        # Rust sources are sbx's own, those the build script writes included, and so is `proc-shim/`,
        # whose two programs are compared through their bytes.
        own = path.endswith(".rs") or relative in OWN_FILES or relative.startswith("proc-shim/")
        if own or os.path.isdir(path):
            continue
        data = read(path)
        name = declared.get(digest(data))
        if name is None:
            yield f"files: {relative} is compiled in, and is neither sbx's own nor in the SBOM"
            continue
        embedded.add(digest(data))
        at = binary.find(data)
        if at < 0:
            yield f"files: {relative} is declared as embedded and its bytes are not in the binary"
        else:
            ranges.append((name, range(at, at + len(data))))
    for content in sorted(set(declared) - embedded, key=declared.get):
        yield f"files: {declared[content]} is in the SBOM, and no file compiled in has its hash"
    copies = collections.Counter()
    for offset in elf_files_in(binary):
        name, held = next((one for one in ranges if offset in one[1]), (None, None))
        if name is None:
            yield f"files: the binary holds a program at byte {offset} that the SBOM does not name"
        elif offset != held.start:
            copies[name] += 1
    named = collections.Counter(
        name for one in walk(document["components"]) for name in values(one, COPIED_INTO)
    )
    for name in sorted(copies.keys() | named.keys()):
        if copies[name] != named[name]:
            yield (
                f"files: {name} holds a copy of {copies[name]} program(s), "
                f"where the SBOM names {named[name]}"
            )


def check_compilers(document, signed):
    declared = set(values(document["metadata"], "sbx:build:compiler"))
    for one in walk(document["components"]):
        declared.update(values(one, "sbx:compiled-by"))
    for path, compilers in signed.items():
        yield from differences(f"compilers of {path}", declared, compilers)


def check_graph(document, binary):
    """The document holds together: one name each, no loose end, and nothing silently unknown."""
    root = document["metadata"]["component"]
    components = [root, *walk(document["components"])]
    refs = [one["bom-ref"] for one in components]
    for ref in sorted({ref for ref in refs if refs.count(ref) > 1}):
        yield f"graph: {ref} names two components"
    edges = {entry["ref"]: entry["dependsOn"] for entry in document["dependencies"]}
    for ref in sorted({*edges, *(on for needs in edges.values() for on in needs)} - set(refs)):
        yield f"graph: {ref} is depended on and has no component"
    reached, waiting = set(), [root["bom-ref"]]
    while waiting:
        ref = waiting.pop()
        if ref not in reached:
            reached.add(ref)
            waiting += edges.get(ref, [])
    stated = {ref for entry in document["compositions"] for ref in entry["dependencies"]}
    for one in components:
        # A file of the mise plugin is a part of it: the plugin carries the version and the license.
        if one["type"] == "file" and "version" not in one:
            continue
        ref, unknown = one["bom-ref"], values(one, "sbx:unknown")
        if ref not in reached:
            yield f"graph: nothing depends on {ref}"
        if ref not in stated:
            yield f"graph: whether the dependencies of {ref} are all known is not said"
        for field, what in (("version", "version"), ("licenses", "license")):
            if bool(one.get(field)) == (what in unknown):
                yield f"graph: the {what} of {ref} is neither given nor said to be unknown"
    sums = {entry["alg"]: entry["content"] for entry in root.get("hashes", [])}
    if sums != {"SHA-256": digest(binary), "SHA-512": digest(binary, "sha512")}:
        yield "graph: the SBOM describes another binary"
    if "vulnerabilities" in document:
        yield "graph: an SBOM names no vulnerability"


def check(options):
    document = json.loads(read(options.sbom))
    build = Build(options.messages, options.target)
    binary = read(options.binary)
    built = os.path.join(ROOT, "target", options.target, "release/sbx")
    target_dir = os.environ.get("CARGO_TARGET_DIR")
    if target_dir:
        built = os.path.join(target_dir, options.target, "release/sbx")
    helpers = [f"{build.out_dir}/{name}.bin" for name in ("sbx-proc-shim", "sbx-cgroup-leaf")]
    signed = {os.path.basename(path): compilers_of(path) for path in [options.binary, *helpers]}
    problems = [
        *check_crates(document, build),
        *check_c_libraries(document, build),
        *check_toolchains(document, build),
        *check_files(document, binary, files_compiled_in(built), ROOT),
        *check_compilers(document, signed),
        *check_graph(document, binary),
    ]
    for problem in problems:
        print(problem, file=sys.stderr)
    if problems:
        raise Refused(f"{options.sbom} does not describe {options.binary}: {len(problems)} problem(s)")
    print(f"{options.sbom} describes {options.binary}")


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    verbs = parser.add_subparsers(required=True)
    for verb in (write, check):
        its = verbs.add_parser(verb.__name__)
        its.set_defaults(run=verb)
        for name in ("binary", "messages", "target"):
            its.add_argument(f"--{name}", required=True)
        if verb is write:
            its.add_argument("--engines")
            its.add_argument("--output", required=True)
        else:
            its.add_argument("--sbom", required=True)
    options = parser.parse_args()
    try:
        options.run(options)
    except Refused as why:
        sys.exit(f"sbom: {why}")


if __name__ == "__main__":
    main()

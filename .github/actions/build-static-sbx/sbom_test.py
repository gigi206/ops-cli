"""Hold `sbom.py check` to what it is for: each way an SBOM can be wrong is one it refuses.

Every case starts from a small build and the SBOM that describes it, breaks one thing, and names the
problem that has to come back. A rule that stopped looking would leave its case without that problem.
"""

import copy
import importlib.util
import json
import os
import sys
import tempfile
import unittest
import unittest.mock

# The script under test is read from its file, and leaves no compiled copy in the checkout.
sys.dont_write_bytecode = True

HERE = os.path.dirname(os.path.realpath(__file__))
SPEC = importlib.util.spec_from_file_location("sbom", os.path.join(HERE, "sbom.py"))
sbom = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(sbom)

TARGET = "x86_64-unknown-linux-musl"
REGISTRY = "registry+https://github.com/rust-lang/crates.io-index"
PROGRAM = b"\x7fELF\x02\x01\x01"
HELPERS = {"sbx-proc-shim": PROGRAM + b" shim", "sbx-cgroup-leaf": PROGRAM + b" leaf"}
FONT = b"a font someone else drew"
COMPILERS = {"rustc version 1.0.0", "clang version 2.0.0"}
GCC = "GCC: (GNU) 3.0.0"
TOOLCHAINS = ("rust-std", "musl", "libzigc", "libunwind", "compiler-rt")
CRATES = f"/t/{TARGET}/release/build/sbx/0a1b/out/rustc0a1b"
RUST = f"/home/me/.rustup/toolchains/1.0.0/lib/rustlib/{TARGET}/lib"
BUILTINS = f"{RUST}/libcompiler_builtins-0a1b.rlib"


def zig(name):
    return f"/cache/zig/o/{'0a1b' * 8}/{name}"


# What the linker kept: the objects rustc compiled, one C library, and what the toolchains link.
KEPT = [
    f"/t/{TARGET}/release/build/sbx/0a1b/out/sbx-0a1b.sbx.0a1b-cgu.0.rcgu.o",
    f"{CRATES}/libaws_lc_sys-0a1b.rlib(0a1b-bcm.o)",
    f"{BUILTINS}(compiler_builtins-0a1b.compiler_builtins.0a1b-cgu.007.rcgu.o)",
    zig("crt1.o"),
    zig("libc.a(/cache/zig/o/0a1b/memchr.o)"),
    zig("libzigc.a(/cache/zig/o/0a1b/zigc_zcu.o)"),
    zig("libunwind.a(/cache/zig/o/0a1b/libunwind.o)"),
    zig("libcompiler_rt.a(/cache/zig/o/0a1b/compiler_rt_zcu.o)"),
]


def link_map(kept, package, kind="bin"):
    """The message rustc reports the map in, with rows that name no file: a section, a symbol."""
    rows = [
        "linker stdout:              VMA              LMA     Size Align Out     In      Symbol",
        "         1000238          1000238     34c0     4 .text",
        *(f"         1000238          1000238       2c     4         {it}:(.text.f)" for it in kept),
        "         1000264          1000264       10     4                 a::symbol",
        "         1000274          1000274       10     4         <internal>:(.comment)",
    ]
    return {
        "reason": "compiler-message",
        "package_id": package,
        "target": {"kind": [kind]},
        "message": {"message": "\n".join(rows)},
    }


def artifact(package, kind="lib", target=TARGET):
    where = f"/t/{target}/release" if target else "/t/release"
    return {
        "reason": "compiler-artifact",
        "package_id": package,
        "target": {"kind": [kind]},
        "filenames": [f"{where}/deps/lib.rlib"],
    }


def crate(name, version, scope, prefix=""):
    ref = f"{prefix}pkg:cargo/{name}@{version}"
    made = sbom.component("library", ref, name, version, scope=scope, licenses=sbom.expression("MIT"))
    return made | {"purl": f"pkg:cargo/{name}@{version}"}


class Checked(unittest.TestCase):
    """A build of a few crates, one C library, two helpers and a font, and its SBOM."""

    def setUp(self):
        held = tempfile.TemporaryDirectory()
        self.addCleanup(held.cleanup)
        self.root = held.name
        self.out_dir = f"{self.root}/out"
        self.binary = PROGRAM + b" sbx " + b" ".join(HELPERS.values()) + b" " + FONT + b" end"
        self.files = [self.put("src/main.rs", b"fn main() {}"), self.put("src/font.woff2", FONT)]
        self.files += [self.put(f"out/{name}.bin", data) for name, data in HELPERS.items()]
        # A build script that watches a directory has it named among the files read.
        self.files.append(f"{self.root}/src")
        self.put(f"out/proc-shim-target/{TARGET}/release/build/libc/liblibc-0a1b.rlib", b"")
        self.messages = [
            artifact(f"{REGISTRY}#linked@1.0.0"),
            artifact(f"{REGISTRY}#aws-lc-sys@2.0.0"),
            artifact(f"{REGISTRY}#a-macro@3.0.0", kind="proc-macro", target=None),
            artifact(f"{REGISTRY}#a-build-tool@4.0.0", target=None),
            artifact(f"path+file://{self.root}/sbx#0.1.0", kind="bin"),
            self.build_script(f"{REGISTRY}#aws-lc-sys@2.0.0", ["static=crypto"]),
            self.build_script(f"path+file://{self.root}/sbx#0.1.0", []),
            link_map(KEPT, f"path+file://{self.root}/sbx#0.1.0"),
            {"reason": "build-finished", "success": True},
        ]
        self.document = self.describe()
        self.signed = {"sbx": set(COMPILERS)}

    def put(self, relative, data):
        path = os.path.join(self.root, relative)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "wb") as file:
            file.write(data)
        return path

    def build_script(self, package, libraries):
        return {
            "reason": "build-script-executed",
            "package_id": package,
            "linked_libs": libraries,
            "out_dir": self.out_dir,
        }

    def describe(self):
        licensed = {"licenses": sbom.expression("MIT")}
        root = sbom.component("application", "sbx", "sbx", "0.1.0", **licensed)
        root["hashes"] = [
            {"alg": "SHA-256", "content": sbom.digest(self.binary)},
            {"alg": "SHA-512", "content": sbom.digest(self.binary, "sha512")},
        ]
        top = [
            crate("linked", "1.0.0", "required"),
            crate("aws-lc-sys", "2.0.0", "required"),
            crate("a-macro", "3.0.0", "excluded"),
            crate("a-build-tool", "4.0.0", "excluded"),
            sbom.component("library", "aws_lc", "AWS-LC", None, **licensed),
            *(
                sbom.component("library", ref, ref, "1.0", **licensed)
                for ref in TOOLCHAINS
            ),
            sbom.component(
                "file", "font", "A Font", "1.0", hashes=sbom.sha256_of(FONT), **licensed
            ),
        ]
        for name, data in HELPERS.items():
            inside = crate("libc", "0.2.0", "required", prefix=f"{name}/")
            hashes = sbom.sha256_of(data)
            top.append(
                sbom.component(
                    "application", name, name, "0.1.0", hashes=hashes, components=[inside], **licensed
                )
            )
        refs = [one["bom-ref"] for one in sbom.walk(top)]
        return {
            "metadata": {
                "component": root,
                "properties": [sbom.prop("sbx:build:compiler", one) for one in sorted(COMPILERS)],
            },
            "components": top,
            "dependencies": [{"ref": "sbx", "dependsOn": refs}],
            "compositions": [{"aggregate": "complete", "dependencies": ["sbx", *refs]}],
        }

    def build(self):
        return sbom.Build(
            self.put("build.jsonl", "\n".join(map(json.dumps, self.messages)).encode()), TARGET
        )

    def problems(self):
        build = self.build()
        return [
            *sbom.check_crates(self.document, build),
            *sbom.check_c_libraries(self.document, build),
            *sbom.check_toolchains(self.document, build),
            *sbom.check_files(self.document, self.binary, self.files, self.root),
            *sbom.check_compilers(self.document, self.signed),
            *sbom.check_graph(self.document, self.binary),
        ]

    def component(self, ref):
        return next(one for one in sbom.walk(self.document["components"]) if one["bom-ref"] == ref)

    def drop(self, ref):
        self.document["components"] = [
            one for one in self.document["components"] if one["bom-ref"] != ref
        ]

    def keep(self, *objects):
        """Have the linker keep `objects`, and nothing else."""
        self.messages[-2] = link_map(objects, self.messages[-2]["package_id"])

    def describe_rust_compiler_rt(self):
        one = sbom.component(
            "library", sbom.RUST_COMPILER_RT, "compiler-rt", "3.0", licenses=sbom.expression("MIT")
        )
        one["properties"] = [sbom.prop("sbx:compiled-by", GCC)]
        self.component("rust-std")["components"] = [one]
        self.document["dependencies"][0]["dependsOn"].append(one["bom-ref"])
        self.document["compositions"][0]["dependencies"].append(one["bom-ref"])

    def assert_refused(self, problem):
        self.assertIn(problem, self.problems())

    def test_the_sbom_of_the_build_is_accepted(self):
        self.assertEqual(self.problems(), [])

    # --- crates

    def test_a_linked_crate_left_out(self):
        self.drop("pkg:cargo/linked@1.0.0")
        self.assert_refused("linked crates: linked 1.0.0 is in the build and not in the SBOM")

    def test_a_crate_the_build_did_not_link(self):
        self.document["components"].append(crate("ghost", "9.0.0", "required"))
        self.assert_refused("linked crates: ghost 9.0.0 is in the SBOM and not in the build")

    def test_a_crate_of_another_version(self):
        self.component("pkg:cargo/linked@1.0.0")["version"] = "1.0.1"
        self.assert_refused("linked crates: linked 1.0.0 is in the build and not in the SBOM")
        self.assert_refused("linked crates: linked 1.0.1 is in the SBOM and not in the build")

    def test_a_crate_that_only_builds_left_out(self):
        self.drop("pkg:cargo/a-macro@3.0.0")
        self.assert_refused("build crates: a-macro 3.0.0 is in the build and not in the SBOM")

    def test_a_linked_crate_said_to_only_build(self):
        self.component("pkg:cargo/linked@1.0.0")["scope"] = "excluded"
        self.assert_refused("linked crates: linked 1.0.0 is in the build and not in the SBOM")

    def test_a_helper_left_out(self):
        self.drop("sbx-cgroup-leaf")
        self.assert_refused("helpers: the SBOM names 1, where sbx embeds 2")

    def test_a_crate_of_a_helper_left_out(self):
        del self.component("sbx-proc-shim")["components"]
        self.assert_refused("crates of sbx-proc-shim: libc is in the build and not in the SBOM")

    # --- C libraries

    def test_a_second_crate_linking_a_c_library(self):
        self.messages.insert(0, self.build_script(f"{REGISTRY}#linked@1.0.0", ["static=other"]))
        self.assert_refused(
            "crates linking a C library: linked is in the build and not in the SBOM"
        )

    def test_the_c_library_left_out(self):
        self.drop("aws_lc")
        self.assert_refused(
            "crates linking a C library: aws-lc-sys is in the build and not in the SBOM"
        )

    # --- what the toolchains link

    def test_a_library_of_a_toolchain_left_out(self):
        for ref in TOOLCHAINS:
            self.drop(ref)
            self.assert_refused(f"toolchains: {ref} is in the build and not in the SBOM")

    def test_a_library_of_a_toolchain_the_linker_did_not_keep(self):
        self.keep(*(one for one in KEPT if "libzigc.a" not in one))
        self.assert_refused("toolchains: libzigc is in the SBOM and not in the build")

    def test_a_library_nothing_describes(self):
        unknown = (
            # One zig adds, then the C library Rust ships, which is not the one described.
            zig("libubsan_rt.a"),
            f"{RUST}/self-contained/libc.a",
            f"{RUST}/libprofiler_builtins-0a1b.rlib",
            # C code in the archive of a crate that declares none, and a library of the machine.
            f"{CRATES}/liblinked-0a1b.rlib",
            "/usr/lib/libc.a",
        )
        for path in unknown:
            self.keep(*KEPT, f"{path}(0a1b.o)")
            self.assertEqual(
                self.problems(), [f"toolchains: {path} is linked, and nothing says what it is"]
            )

    def test_the_c_of_rust_left_out(self):
        self.keep(*KEPT, f"{BUILTINS}(0a1b-aarch64.o)")
        self.signed["sbx"].add(GCC)
        self.assertEqual(
            self.problems(),
            [
                "toolchains: rust-std/compiler-rt is in the build and not in the SBOM",
                f"compilers of sbx: {GCC} is in the build and not in the SBOM",
            ],
        )
        self.describe_rust_compiler_rt()
        self.assertEqual(self.problems(), [])

    def test_the_c_of_rust_where_the_linker_kept_none(self):
        self.describe_rust_compiler_rt()
        self.assertEqual(
            self.problems(),
            [
                "toolchains: rust-std/compiler-rt is in the SBOM and not in the build",
                f"compilers of sbx: {GCC} is in the SBOM and not in the build",
            ],
        )

    # --- files

    def test_a_file_compiled_in_that_nothing_describes(self):
        self.files.append(self.put("src/vendored.js", b"someone else's script"))
        self.assert_refused(
            "files: src/vendored.js is compiled in, and is neither sbx's own nor in the SBOM"
        )

    def test_an_embedded_file_that_changed(self):
        self.put("src/font.woff2", b"another font")
        self.assert_refused(
            "files: src/font.woff2 is compiled in, and is neither sbx's own nor in the SBOM"
        )

    def test_an_embedded_file_the_binary_does_not_hold(self):
        self.binary = self.binary.replace(FONT, b"")
        self.assert_refused(
            "files: src/font.woff2 is declared as embedded and its bytes are not in the binary"
        )

    def test_a_declared_file_that_is_not_compiled_in(self):
        self.files = [path for path in self.files if not path.endswith(".woff2")]
        self.assert_refused("files: A Font is in the SBOM, and no file compiled in has its hash")

    def test_a_program_in_the_binary_that_nothing_describes(self):
        at = len(self.binary)
        self.binary += PROGRAM + b" smuggled"
        self.assert_refused(
            f"files: the binary holds a program at byte {at} that the SBOM does not name"
        )

    def test_a_program_copied_into_an_embedded_one(self):
        """An engine is declared by its bytes, and a program inside them is still one to name."""
        engine = PROGRAM + b" nix " + PROGRAM + b" a shell"
        self.binary += engine
        self.files.append(self.put("out/bundled_nix.bin", engine))
        hashes = sbom.sha256_of(engine)
        self.document["components"].append(sbom.component("application", "nix", "nix", "1", hashes=hashes))
        shell = sbom.component(
            "application", "shell", "shell", "1", properties=[sbom.prop(sbom.COPIED_INTO, "nix")]
        )
        for named in range(3):
            problems = [
                *sbom.check_files(self.document, self.binary, self.files, self.root)
            ]
            told = f"files: nix holds a copy of 1 program(s), where the SBOM names {named}"
            self.assertEqual(problems, [] if named == 1 else [told])
            self.document["components"].append(shell)

    # --- compilers

    def test_a_compiler_the_sbom_does_not_name(self):
        self.signed["sbx"].add(GCC)
        self.assert_refused(f"compilers of sbx: {GCC} is in the build and not in the SBOM")

    def test_a_compiler_that_signed_nothing(self):
        self.signed["sbx"].remove("clang version 2.0.0")
        self.assert_refused(
            "compilers of sbx: clang version 2.0.0 is in the SBOM and not in the build"
        )

    # --- the document itself

    def test_a_version_silently_missing(self):
        del self.component("font")["version"]
        self.component("font")["type"] = "library"
        self.assert_refused("graph: the version of font is neither given nor said to be unknown")

    def test_a_license_silently_missing(self):
        del self.component("pkg:cargo/linked@1.0.0")["licenses"]
        self.assert_refused(
            "graph: the license of pkg:cargo/linked@1.0.0 is neither given nor said to be unknown"
        )

    def test_a_dependency_without_a_component(self):
        self.document["dependencies"][0]["dependsOn"].append("nowhere")
        self.assert_refused("graph: nowhere is depended on and has no component")

    def test_a_component_nothing_depends_on(self):
        self.document["dependencies"][0]["dependsOn"].remove("font")
        self.assert_refused("graph: nothing depends on font")

    def test_two_components_of_one_name(self):
        self.document["components"].append(copy.deepcopy(self.component("font")))
        self.assert_refused("graph: font names two components")

    def test_a_completeness_left_unsaid(self):
        self.document["compositions"][0]["dependencies"].remove("font")
        self.assert_refused(
            "graph: whether the dependencies of font are all known is not said"
        )

    def test_the_sbom_of_another_binary(self):
        self.binary += b"!"
        self.assert_refused("graph: the SBOM describes another binary")

    def test_a_vulnerability(self):
        self.document["vulnerabilities"] = []
        self.assert_refused("graph: an SBOM names no vulnerability")

    # --- the records themselves

    def test_a_build_without_a_link_map_is_no_record(self):
        sbx = self.messages[-2]["package_id"]
        others = (
            artifact(sbx, kind="bin"),
            link_map([], sbx),
            # A map of another link is not the one of the binary.
            link_map(KEPT, sbx, kind="custom-build"),
            link_map(KEPT, f"{REGISTRY}#linked@1.0.0"),
        )
        for message in others:
            self.messages[-2] = message
            with self.assertRaisesRegex(sbom.Refused, "does not record what the linker kept"):
                self.build()

    def test_a_build_that_did_not_finish_is_no_record(self):
        for last in ([], [{"reason": "build-finished", "success": False}]):
            self.messages = self.messages[:-1] + last
            with self.assertRaisesRegex(sbom.Refused, "does not record a build that finished"):
                self.build()
            self.messages.append({})

    def test_a_record_without_the_build_script_of_sbx_is_refused(self):
        self.messages = [m for m in self.messages if m.get("out_dir") is None]
        with self.assertRaisesRegex(sbom.Refused, "does not record the build script of sbx"):
            self.build()


class Written(unittest.TestCase):
    """What `write` refuses to describe, and how it reads what it describes."""

    def test_a_font_that_was_replaced_is_refused(self):
        about = {"src/main.rs": sbom.THIRD_PARTY_FILES["src/web/assets/fonts/instrument-sans.woff2"]}
        known, sbom.THIRD_PARTY_FILES = sbom.THIRD_PARTY_FILES, about
        try:
            with self.assertRaisesRegex(sbom.Refused, "src/main.rs is not the file whose version"):
                sbom.add_files(sbom.Sbom())
        finally:
            sbom.THIRD_PARTY_FILES = known

    def embed_nix(self, engine):
        """Describe `engine` as the `nix` embedded, whose path is `/nix/store/one/bin/nix`."""
        with tempfile.TemporaryDirectory() as out_dir:
            with open(f"{out_dir}/bundled_nix.bin", "wb") as file:
                file.write(PROGRAM)
            build = type("Build", (), {"out_dir": out_dir})
            made = sbom.Sbom()
            with unittest.mock.patch.dict(os.environ, SBX_BUNDLED_NIX="/nix/store/one/bin/nix"):
                sbom.add_engines(made, build, {"nix": engine})
            return made

    def test_an_engine_nixpkgs_does_not_describe_is_refused(self):
        with self.assertRaisesRegex(sbom.Refused, "the nix embedded is /nix/store/one/bin/nix"):
            self.embed_nix({"out": "/nix/store/other", "components": [{}, {}]})

    def test_an_engine_described_without_a_library_is_refused(self):
        with self.assertRaisesRegex(sbom.Refused, "describes no library nix is built from"):
            self.embed_nix({"out": "/nix/store/one", "components": [{}]})

    def test_a_program_an_engine_copies_is_described_as_one(self):
        def package(name, *inputs):
            licenses = [{"spdx": "GPL-2.0-only", "name": "GPL"}]
            about = {"version": "1", "licenses": licenses, "homepage": None, "sources": []}
            return about | {"drv": name, "name": name, "inputs": list(inputs)}

        made = self.embed_nix({
            "out": "/nix/store/one",
            "root": "nix",
            "components": [package("nix", "store"), package("store", "shell"), package("shell")],
            "copied": ["shell"],
            "libc": package("musl"),
            "compiler": package("gcc"),
        })
        store, shell = (
            next(one for one in made.components if one["bom-ref"] == ref) for ref in ("store", "shell")
        )
        self.assertEqual((store["type"], sbom.values(store, sbom.COPIED_INTO)), ("library", []))
        self.assertEqual((shell["type"], sbom.values(shell, sbom.COPIED_INTO)), ("application", ["nix"]))
        self.assertEqual((shell["scope"], sbom.values(shell, "sbx:linked")), ("required", []))
        self.assertEqual(made.edges["store"], ["shell"])
        self.assertEqual(made.edges["shell"], ["gcc", "musl"])

    def test_only_the_objects_kept_say_who_compiled_the_c_of_rust(self):
        """The archive holds objects the linker left out, and their compiler is not the binary's."""
        listing = "".join(
            f"\nFile: {BUILTINS}({member})\n\n"
            f"String dump of section '.comment':\n  [     1]  {by}\n\n"
            for member, by in (("0a1b-aarch64.o", GCC), ("0a1b-absvdi2.o", "GCC: (GNU) 4.0.0"))
        )
        kept = {BUILTINS: {"0a1b-aarch64.o", "compiler_builtins-0a1b.0a1b-cgu.007.rcgu.o"}}
        build = type("Build", (), {"kept": kept})
        with unittest.mock.patch.object(sbom, "run", return_value=listing):
            (made,) = sbom.rust_compiler_rt(build, "LLVM version: 9.8.7\n", "1.0.0")
        self.assertEqual((made["bom-ref"], made["version"]), (sbom.RUST_COMPILER_RT, "9.8.7"))
        self.assertEqual(sbom.values(made, "sbx:compiled-by"), [GCC])
        # Only Rust objects: nothing to describe.
        kept[BUILTINS].remove("0a1b-aarch64.o")
        self.assertEqual(list(sbom.rust_compiler_rt(build, "LLVM version: 9.8.7\n", "1.0.0")), [])

    def test_a_package_id_is_read_in_both_spellings(self):
        self.assertEqual(sbom.package_of(f"{REGISTRY}#serde@1.2.3"), ("serde", "1.2.3"))
        self.assertEqual(sbom.package_of("path+file:///home/me/sbx#0.1.0"), ("sbx", "0.1.0"))
        self.assertEqual(sbom.package_of("path+file:///home/me/tree#sbx@0.1.0"), ("sbx", "0.1.0"))

    def test_what_is_unknown_is_written_down(self):
        made = sbom.component("library", "a", "a")
        self.assertEqual(sbom.values(made, "sbx:unknown"), ["version", "license"])

    def test_an_old_license_spelling_becomes_an_expression(self):
        self.assertEqual(sbom.expression("MIT/Apache-2.0")[0]["expression"], "MIT OR Apache-2.0")

    def test_the_plugin_derives_from_the_two_projects_of_its_notice(self):
        made = sbom.Sbom()
        sbom.add_mise_plugin(made)
        first, second = made.components[0]["pedigree"]["ancestors"]
        self.assertEqual((first["name"], first["version"]), ("jbadeau/mise-nix", "0.19.0"))
        self.assertEqual(second["name"], "mise-plugins/mise-nix")
        self.assertEqual(sbom.values(second, "sbx:unknown"), ["version"])


if __name__ == "__main__":
    unittest.main()

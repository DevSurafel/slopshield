"""Finding out how to build a project. A slopshield.yml recipe always wins over detection."""

from __future__ import annotations

from collections.abc import Collection
from dataclasses import dataclass

from .config import Config

# _FORTIFY_SOURCE is off because its own checks abort before AddressSanitizer can say what happened.
SANITIZE = "-g -O1 -fsanitize=address,undefined -fno-omit-frame-pointer -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=0"
SANITIZER_ENV = {
    "CFLAGS": SANITIZE,
    "CXXFLAGS": SANITIZE,
    "LDFLAGS": "-fsanitize=address,undefined",
}


@dataclass(frozen=True)
class Recipe:
    name: str
    language: str
    command: str
    test: str
    instrumented: bool = False


_MAKE_ARGS = 'CC="${CC:-cc}" CFLAGS="$CFLAGS" CXXFLAGS="$CXXFLAGS" LDFLAGS="$LDFLAGS"'
_AUTOTOOLS = "./configure --disable-shared --enable-static && make -j2"

# Checked in order. The files are looked up at the root of the repository.
_DETECT: tuple[tuple[tuple[str, ...], Recipe], ...] = (
    (
        ("CMakeLists.txt",),
        Recipe(
            "CMake",
            "c",
            "cmake -S . -B build -DCMAKE_BUILD_TYPE=Debug -DBUILD_SHARED_LIBS=OFF"
            " && cmake --build build -j2",
            "ctest --test-dir build --output-on-failure",
            True,
        ),
    ),
    (
        ("meson.build",),
        Recipe(
            "Meson",
            "c",
            "meson setup build --wrap-mode=nodownload -Ddefault_library=static"
            " && meson compile -C build",
            "meson test -C build",
            True,
        ),
    ),
    (("configure",), Recipe("autotools", "c", _AUTOTOOLS, "make check", True)),
    (
        ("configure.ac",),
        Recipe("autotools", "c", f"autoreconf -fi && {_AUTOTOOLS}", "make check", True),
    ),
    (
        ("configure.in",),
        Recipe("autotools", "c", f"autoreconf -fi && {_AUTOTOOLS}", "make check", True),
    ),
    (("Cargo.toml",), Recipe("Cargo", "rust", "cargo build --offline", "cargo test --offline")),
    (("go.mod",), Recipe("Go", "go", "go build ./...", "go test ./...")),
    (("pom.xml",), Recipe("Maven", "java", "mvn -o -q -DskipTests package", "mvn -o -q test")),
    (
        ("build.gradle", "build.gradle.kts"),
        Recipe("Gradle", "java", "gradle --offline assemble", "gradle --offline test"),
    ),
    (
        ("pyproject.toml", "setup.py", "setup.cfg"),
        Recipe("Python (no build, runs from source)", "python", "true", "python3 -m pytest -q"),
    ),
    (
        ("package.json",),
        Recipe("npm (no build, runs from source)", "javascript", "true", "npm test"),
    ),
    (
        ("Makefile", "makefile", "GNUmakefile"),
        Recipe("Make", "c", f"make -j2 {_MAKE_ARGS}", f"make test {_MAKE_ARGS}", True),
    ),
)


def detect(files: Collection[str]) -> Recipe | None:
    root = {f for f in files if "/" not in f}
    for names, recipe in _DETECT:
        if any(n in root for n in names):
            return recipe
    return None


def choose_recipe(files: Collection[str], config: Config) -> Recipe | None:
    """The instrumented build if there is one, then the plain configured build, then detection."""
    detected = detect(files)
    language = detected.language if detected else "c"
    test = config.build.test or (detected.test if detected else "")
    if config.build.instrumented:
        return Recipe(
            "slopshield.yml, instrumented", language, config.build.instrumented, test, True
        )
    if config.build.command:
        return Recipe("slopshield.yml", language, config.build.command, test)
    if detected and config.build.test:
        return Recipe(detected.name, language, detected.command, test, detected.instrumented)
    return detected

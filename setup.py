"""Build the optional C backend (``doccrypt.crypto.primitives._cfast``).

Project metadata lives in ``pyproject.toml``; this file only declares the C
extension. It is marked optional: without a C compiler the build prints a
warning, installation still succeeds, and DocCrypt uses its pure-Python
backends.
"""

from setuptools import Extension, setup
from setuptools.command.build_ext import build_ext


class OptimizingBuildExt(build_ext):
    def build_extensions(self):
        flags = ["/O2"] if self.compiler.compiler_type == "msvc" else ["-O3"]
        for ext in self.extensions:
            ext.extra_compile_args = flags
        super().build_extensions()


setup(
    ext_modules=[
        Extension(
            "doccrypt.crypto.primitives._cfast",
            sources=["src/doccrypt/crypto/primitives/_cfast.c"],
            optional=True,
        )
    ],
    cmdclass={"build_ext": OptimizingBuildExt},
)

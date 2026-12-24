from setuptools import Extension, setup
from Cython.Build import cythonize


extension = Extension("_sha512_cy", sources=["_sha512_cy.pyx"])

setup(
    ext_modules=cythonize(
        [extension],
        compiler_directives={
            "language_level": 3,
            "boundscheck": False,
            "wraparound": False,
            "initializedcheck": False,
        },
    )
)

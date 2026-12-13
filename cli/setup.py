from setuptools import find_packages, setup

from cybersentinel import __version__

setup(
    name="cybersentinel-cli",
    version=__version__,
    description="Scriptable client for the CyberSentinel detection API",
    packages=find_packages(),
    python_requires=">=3.12",
    install_requires=[],
    entry_points={"console_scripts": ["cybersentinel=cybersentinel.main:main"]},
)

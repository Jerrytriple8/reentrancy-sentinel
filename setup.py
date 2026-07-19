from setuptools import setup, find_packages

setup(
    name="reentrancy-sentinel",
    version="0.1.0",
    description="Static analyzer for reentrancy vulnerabilities in Solidity smart contracts",
    long_description=open("README.md").read(),
    long_description_content_type="text/markdown",
    author="Reentrancy Sentinel Contributors",
    license="MIT",
    packages=find_packages(),
    python_requires=">=3.10",
    entry_points={"console_scripts": ["reentrancy-sentinel=reentrancy_sentinel.cli:run"]},
    classifiers=[
        "Development Status :: 3 - Alpha",
        "Intended Audience :: Developers",
        "License :: OSI Approved :: MIT License",
        "Programming Language :: Python :: 3",
        "Topic :: Security",
    ],
)

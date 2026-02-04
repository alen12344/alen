from setuptools import setup, find_packages

setup(
    name="alen",
    version="2.1.0",
    description="Evidence-first web security audit & pentesting assistant (authorized only)",
    author="SUPRI PES",
    author_email="alenkesuma@gmail.com",
    url="https://github.com/alen12344/alen",
    packages=find_packages(),
    include_package_data=True,
    install_requires=[
        "rich>=13.7.0",
        "requests>=2.31.0",
        "PyYAML>=6.0.1",
    ],
    entry_points={
        "console_scripts": [
            "alen=alen.cli:main",
        ]
    },
    classifiers=[
        "Programming Language :: Python :: 3",
        "Operating System :: POSIX :: Linux",
        "License :: OSI Approved :: MIT License",
        "Topic :: Security",
    ],
    python_requires=">=3.9",
)

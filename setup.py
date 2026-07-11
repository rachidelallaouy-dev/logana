from setuptools import setup, find_packages

setup(
    name='loganalyzer',
    version='0.1.0',
    description='Linux log analysis and threat detection CLI',
    packages=find_packages(),
    package_dir={'': '.'},
    py_modules=['main'],
    include_package_data=True,
    install_requires=[
        'pandas',
        'reportlab',
        'matplotlib',
        'pytest',
        'seaborn',
    ],
    entry_points={
        'console_scripts': [
            'loganalyzer=main:main',
        ],
    },
)

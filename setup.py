from setuptools import setup, find_packages
setup(name='netspectre', version='1.0.0', author='Yassine Lasraoui',
      url='https://github.com/redX000/NetSpectre', packages=find_packages(),
      python_requires='>=3.7',
      entry_points={'console_scripts': ['netspectre=netspectre.__main__:main']})

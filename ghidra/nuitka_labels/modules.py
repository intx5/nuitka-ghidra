"""Sort modules into standard library, known libraries and everything else.

Only the name of the top-level package decides. A name is no evidence: a hostile program can
call its own module "requests". So the class only says where to look first, and no module is
ever left out of a report.
"""

STDLIB, KNOWN_LIBRARY, USER_CANDIDATE = "STDLIB", "KNOWN_LIBRARY", "USER_CANDIDATE"
GROUPS = (USER_CANDIDATE, KNOWN_LIBRARY, STDLIB)  # what to look at first

# sys.stdlib_module_names of Python 3.12 and 3.14, and some modules that older versions had.
_STDLIB = frozenset("""
__future__ __hello__ __phello__ _abc _aix_support _android_support _apple_support _ast _ast_unparse _asyncio
_bisect _blake2 _bootlocale _bz2 _codecs _codecs_cn _codecs_hk _codecs_iso2022 _codecs_jp _codecs_kr _codecs_tw
_collections _collections_abc _colorize _compat_pickle _compression _contextvars _crypt _csv _ctypes _curses
_curses_panel _datetime _dbm _decimal _elementtree _frozen_importlib _frozen_importlib_external _functools _gdbm
_hashlib _heapq _hmac _imp _interpchannels _interpqueues _interpreters _io _ios_support _json _locale _lsprof
_lzma _markupbase _md5 _msi _multibytecodec _multiprocessing _opcode _opcode_metadata _operator _osx_support
_overlapped _pickle _posixshmem _posixsubprocess _py_abc _py_warnings _pydatetime _pydecimal _pyio _pylong
_pyrepl _queue _random _remote_debugging _scproxy _sha1 _sha2 _sha3 _signal _sitebuiltins _socket _sqlite3 _sre
_ssl _stat _statistics _string _strptime _struct _suggestions _symtable _sysconfig _thread _threading_local
_tkinter _tokenize _tracemalloc _types _typing _uuid _warnings _weakref _weakrefset _winapi _wmi _zoneinfo _zstd
abc aifc annotationlib antigravity argparse array ast asynchat asyncio asyncore atexit audioop base64 bdb
binascii binhex bisect builtins bz2 cProfile calendar cgi cgitb chunk cmath cmd code codecs codeop collections
colorsys compileall compression concurrent configparser contextlib contextvars copy copyreg crypt csv ctypes
curses dataclasses datetime dbm decimal difflib dis distutils doctest dummy_threading email encodings ensurepip
enum errno faulthandler fcntl filecmp fileinput fnmatch formatter fractions ftplib functools gc genericpath
getopt getpass gettext glob graphlib grp gzip hashlib heapq hmac html http idlelib imaplib imghdr imp importlib
inspect io ipaddress itertools json keyword lib2to3 linecache locale logging lzma macpath mailbox mailcap
marshal math mimetypes mmap modulefinder msilib msvcrt multiprocessing netrc nis nntplib nt ntpath nturl2path
numbers opcode operator optparse os ossaudiodev parser pathlib pdb pickle pickletools pipes pkgutil platform
plistlib poplib posix posixpath pprint profile pstats pty pwd py_compile pyclbr pydoc pydoc_data pyexpat queue
quopri random re readline reprlib resource rlcompleter runpy sched secrets select selectors shelve shlex shutil
signal site smtpd smtplib sndhdr socket socketserver spwd sqlite3 sre_compile sre_constants sre_parse ssl stat
statistics string stringprep struct subprocess sunau symbol symtable sys sysconfig syslog tabnanny tarfile
telnetlib tempfile termios textwrap this threading time timeit tkinter token tokenize tomllib trace traceback
tracemalloc tty turtle turtledemo types typing unicodedata unittest urllib uu uuid venv warnings wave weakref
webbrowser winreg winsound wsgiref xdrlib xml xmlrpc zipapp zipfile zipimport zlib zoneinfo
""".split())

# Import names of widely used packages. An unknown library is a USER_CANDIDATE, which is the safe mistake.
_KNOWN = frozenset("""
absl aiofiles aiohttp aiosignal alembic altair altgraph annotated_types anyio apscheduler argon2 arrow asgiref
asttokens async_timeout asyncpg attr attrs autobahn babel backoff bcrypt billiard black bleach blinker bokeh
boto boto3 botocore bottle brotli bs4 build cachetools celery certifi cffi chardet charset_normalizer cherrypy
click cloudpickle clr colorama coloredlogs comtypes configobj construct contourpy Crypto Cryptodome cryptography
cssselect cv2 cycler cython_runtime dash dask dateparser dateutil decorator defusedxml deprecated dill discord
distro django dns docker docutils docx dotenv et_xmlfile exceptiongroup execnet executing fastapi filelock fire
flask flet fontTools fpdf frozenlist fsspec gevent gi git gitdb glfw google googleapiclient greenlet grpc
gunicorn h11 h2 h5py hpack html5lib httpcore httpie httplib2 httpx humanize hypercorn hyperframe idna imageio
importlib_metadata importlib_resources itsdangerous jaraco jedi jinja2 jmespath joblib jsonpickle jsonschema jwt
keras keyboard keyring kivy kiwisolver kombu lazy_loader ldap3 librosa lief llvmlite loguru lxml lz4 mako
markdown markdown_it markupsafe marshmallow matplotlib mdurl more_itertools mouse moviepy mpmath msgpack
multidict multipart mypy_extensions mysql MySQLdb nacl networkx nltk numba numexpr numpy oauthlib openai OpenGL
openpyxl OpenSSL orjson packaging pandas paramiko parso passlib pathspec patsy peewee pefile pexpect pikepdf PIL
pip pkg_resources platformdirs playwright plotly pluggy ply pooch prettytable prompt_toolkit propcache psutil
psycopg psycopg2 ptyprocess pyarrow pyasn1 pyasn1_modules pyaudio pyautogui pycparser pydantic pydantic_core
pydantic_settings pydub pygame pyglet pygments pymongo pymysql pynput pyparsing pypdf PyPDF2 pyperclip PyQt5
PyQt6 pyrsistent pyscreeze PySide2 PySide6 pytest pythoncom pythonwin pytweening pytz pywintypes qrcode qtpy
rapidfuzz redis referencing regex requests requests_oauthlib requests_toolbelt rich rpds rsa ruamel scapy scipy
scrapy seaborn selenium semver sentry_sdk serial setuptools shapely shiboken2 shiboken6 simplejson sip six
skimage sklearn smmap sniffio socks sockshandler sortedcontainers soupsieve sphinx sqlalchemy sqlparse starlette
statsmodels streamlit sympy tabulate telebot telegram telethon tenacity tensorflow termcolor textual
threadpoolctl tifffile tiktoken toml tomli tomli_w tomlkit toolz torch torchvision tornado tqdm traitlets
transformers trio trio_websocket twisted typer typing_extensions typing_inspection tzdata tzlocal ujson
unidecode urllib3 uvicorn uvloop validators vine virtualenv volatility3 waitress watchdog wcwidth
webdriver_manager webencodings websocket websockets werkzeug wheel win32api win32com win32con win32gui
win32process wmi wrapt wsproto wx xlrd xlsxwriter xlwt xmltodict yaml yarl yt_dlp zipp zmq zope zstandard
""".split())

# Modules that Nuitka itself makes: code that runs before or after a module, and a copy of
# the main program for processes started by multiprocessing.
_TRIGGERS = ("-preLoad", "-postLoad")
_MAIN = ("__main__", "__parents_main__")


def classify(name, compiled):
    """(class, why). `compiled` is false for modules that are stored as bytecode."""
    base = next((name.removesuffix(end) for end in _TRIGGERS if name.endswith(end)), name)
    top = base.partition(".")[0]
    if base in _MAIN:
        return USER_CANDIDATE, "the main program"
    if top in _STDLIB:
        if compiled and base == name:
            return STDLIB, "by its name only; it was compiled to C, which is unusual for the standard library"
        return STDLIB, "by its name only"
    if top in _KNOWN:
        return KNOWN_LIBRARY, "by its name only"
    return USER_CANDIDATE, "not a known name"

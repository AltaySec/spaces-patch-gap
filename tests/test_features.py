import pytest

from spaces_patch_gap.features import local_imports, read_code


def comps(code):
    return read_code({"app.py": code}).components


@pytest.mark.parametrize("code,expected", [
    ("import gradio as gr\ngr.JSON()", {"JSON"}),
    ("import gradio\ngradio.components.Audio()", {"Audio"}),
    ("from gradio import DataFrame as D\nD()", {"Dataframe"}),
    ("from gradio.components import FileExplorer\nFileExplorer()", {"FileExplorer"}),
    ("import gradio as gr\ngr.inputs.File()", {"File"}),
    ("import gradio as gr\ngr.Interface(f, 'image', ['json', 'label'])", {"JSON"}),
    ("import gradio as gr\nouts=['json']\ngr.Interface(fn=f, inputs='mic', outputs=outs)", {"JSON", "Audio"}),
    ("import gradio as gr\ngr.Microphone()", {"Audio"}),
    ("import gradio as gr\ngr.DateTime()", {"DateTime"}),
    ("import gradio as gr\ngr.Textbox('json')", set()),
    ("import gradio as gr\nimport json\njson.dumps({})\ngr.Textbox()", set()),
    ("import pandas as pd\nimport gradio as gr\npd.DataFrame()", set()),
    ("import gradio as gr\n# gr.JSON()\ngr.Textbox()", set()),
    ("def f():\n    return gr.JSON()\nimport gradio as gr", {"JSON"}),
])
def test_components(code, expected):
    assert comps(code) == expected


def test_broken_syntax_falls_back():
    f = read_code({"app.py": "import gradio as gr\ngr.JSON(\nprint 'x'"})
    assert f.unparsed == 1 and f.uses_gradio and "JSON" in f.components


@pytest.mark.parametrize("code,space,other", [
    ("import gradio as gr\ngr.load('spaces/a/b')", True, False),
    ("import gradio as gr\ngr.load('a/b', src='spaces')", True, False),
    ("import gradio as gr\ngr.load('models/a/b')", False, True),
    ("import gradio as gr\ngr.Interface.load('huggingface/a/b')", False, True),
    ("import gradio as gr\ngr.load(name='x', src=registry)", False, True),
    ("import gradio as gr\ngr.load(f'models/{m}')", False, True),
    ("import gradio as gr\ngr.load(addr)", True, False),
    ("import gradio as gr\nwith gr.Blocks() as demo:\n    demo.load(f, None, None)", False, False),
])
def test_load(code, space, other):
    f = read_code({"app.py": code})
    assert (f.loads_space, f.loads_other) == (space, other)


def test_flags():
    f = read_code({"app.py": "import gradio as gr\nimport os\nos.system('pip install -q gradio==3.1')\nd=gr.Blocks()\nd.launch(auth=('a','b'), share=True)"})
    assert f.auth and f.share and f.installs_gradio
    f = read_code({"app.py": "import gradio as gr\nos.system('pip install gradio-client')\ngr.Blocks().launch(auth=None, share=False)"})
    assert not (f.auth or f.share or f.installs_gradio)


@pytest.mark.parametrize("line,expected", [
    ("os.system('pip install gradio==4.1')", True),
    ("subprocess.run([sys.executable, '-m', 'pip', 'install', 'gradio'])", True),
    ("os.system('pip install -U gradio')", True),
    ("raise ImportError(\"run pip install 'smolagents[gradio]'\")", False),
    ("os.system('pip install smolagents[gradio]')", False),
    ("print('pip install gradio')", False),
    ("os.system('pip install gradio_client')", False),
])
def test_runtime_install(line, expected):
    assert read_code({"app.py": "import gradio as gr\n" + line}).installs_gradio == expected


def test_local_imports():
    py = {"app.py", "ui/__init__.py", "ui/tab.py", "util.py", "ui/x.py"}
    assert set(local_imports("import util, numpy\nfrom ui import tab\n", "app.py", py)) == {"util.py", "ui/__init__.py", "ui/tab.py"}
    assert local_imports("from .x import y\n", "ui/tab.py", py) == ["ui/x.py"]

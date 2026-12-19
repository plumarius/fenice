# Logo sources

These scripts make every file in `docs/assets/logo/`. The hexagons sit on
an exact flat-top grid, and the text is drawn as outlines, so the SVG files
need no installed font.

The text uses [Figtree](https://github.com/erikdkennedy/figtree) (SIL Open
Font License). The font file is not in the repo; download it first.

```
curl -sSfLo /tmp/Figtree.ttf 'https://github.com/google/fonts/raw/main/ofl/figtree/Figtree%5Bwght%5D.ttf'
python3 -m venv /tmp/logo-venv && /tmp/logo-venv/bin/pip install fonttools
cd docs/assets/logo/src
/tmp/logo-venv/bin/python lockup.py /tmp/Figtree.ttf ..
/tmp/logo-venv/bin/python build_icon.py ..
/tmp/logo-venv/bin/python build_social.py /tmp/Figtree.ttf ..
```

The PNG files and `favicon.ico` are rendered from the SVG files with
`rsvg-convert` and ImageMagick, for example:

```
rsvg-convert -w 1024 ../fenice-logo.svg -o ../fenice-logo.png
```

| File | What it sets |
|---|---|
| `mark.py` | The phoenix shape and the three colors |
| `icon.py` | The simple icon for small sizes |
| `lockup.py` | The name, the slogan and the light and dark logos |

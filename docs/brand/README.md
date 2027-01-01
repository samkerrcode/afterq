# AfterQ brand assets

The mark is a lowercase **q** drawn on a triangular grid: a hexagonal ring of 18 triangles with a three-triangle tail. Each facet is a flat colour, shading from teal at the top left to blue at the bottom right. The wordmark is `afterq` in IBM Plex Mono SemiBold (SIL Open Font License), converted to outlines so no font is needed to render it. The final `q` takes the accent colour.

| File | Use |
|---|---|
| `afterq-logo-dark.svg` | Mark and wordmark, for dark backgrounds |
| `afterq-logo-light.svg` | Mark and wordmark, for light backgrounds |
| `afterq-mark-dark.svg` | Mark only, for dark backgrounds |
| `afterq-mark-light.svg` | Mark only, for light backgrounds |
| `afterq-icon.svg`, `afterq-icon-512.png` | App icon or avatar: the mark on a dark rounded tile |
| `afterq-social-card.png` | Repository social preview (1280 × 640) |

All SVGs have transparent backgrounds except the icon. To pick a variant automatically on GitHub, use a `<picture>` element, as the top-level [README](../../README.md) does:

```html
<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/brand/afterq-logo-dark.svg">
  <img alt="AfterQ" src="docs/brand/afterq-logo-light.svg" width="300">
</picture>
```

Don't move, rename or delete the two logo files. The [Python package's README](../../crates/afterq-py/README.md) loads them from `main` by absolute URL, and the page of each version on PyPI keeps the README it was published with.

## Colours

| Role | Dark background | Light background |
|---|---|---|
| Background | `#101827` | `#e7f0fa` |
| Text | `#e7f0fa` | `#101827` |
| Accent (`q`) | `#40d9d0` | `#0b7f79` |
| Mark, teal end | `#40d9d0` | `#0b8f88` |
| Mark, blue end | `#638bff` | `#3a5ce0` |

## Regenerating

The SVGs come from [`tools/gen_brand.py`](tools/gen_brand.py), which holds the geometry and the facet colours. It needs Python with `fontTools` and the IBM Plex Mono SemiBold TTF. Neither is a project dependency, and the font isn't committed. From the repository root:

```sh
python3 -I docs/brand/tools/gen_brand.py docs/brand path/to/IBMPlexMono-SemiBold.ttf
```

`afterq-icon-512.png` is `afterq-icon.svg` rendered at 512 × 512 with a transparent background, for example with headless Chrome:

```sh
printf '<body style="margin:0"><img src="afterq-icon.svg" width="512">' > docs/brand/icon.html
chrome --headless --hide-scrollbars --default-background-color=00000000 --window-size=512,512 \
  --screenshot=docs/brand/afterq-icon-512.png "file://$PWD/docs/brand/icon.html"
rm docs/brand/icon.html
```

The social card was made separately and isn't generated here.

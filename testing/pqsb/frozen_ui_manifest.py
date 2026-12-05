"""Test-only frozen Q UI build, retaining Unix hardware models.

Normal simulator loads shared sources into its 9 MiB heap. Freezing those
modules permits a bounded-heap integration check closer to the Q build; Unix
object widths and hardware models still differ from the physical Q.
"""
import os

here = os.getcwd()
shared = os.path.abspath(os.path.join(here, '../../shared'))
variant = os.path.abspath(os.path.join(here, '../../unix/variant'))
include(os.path.join(variant, 'manifest.py'))
include(os.path.abspath(os.path.join(here, '../../external/libngu/ngu/manifest.py')))
overrides = set(os.listdir(variant))
scripts = []
for name in sorted(os.listdir(shared)):
    if name.endswith('.py') and not name.startswith('manifest') and name not in overrides:
        scripts.append(name)
freeze_as_mpy(shared, scripts, opt=0)

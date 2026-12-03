Aegis - password manager for Windows
====================================

Install
  1. Put aegis.exe in a folder of your choice (for example %LOCALAPPDATA%\Programs\Aegis).
     There is no installer: the file is the whole program.
  2. Start it. The first start sets up what the browsers need to talk to the app (a registry
     entry for Firefox, Chrome and Edge under your user, and a small file in
     %APPDATA%\Aegis\native-messaging). No administrator rights are asked for.
     Every normal start checks that this is still right, so you can move or rename the file:
     start it from its new place once.
  3. "Start with Windows" is a setting inside the app.

Remove
  1. Close Aegis.
  2. Run:   aegis.exe --uninstall
     A message tells what was removed: the entries of the three browsers, the manifests and the
     "Start with Windows" entry.
  3. Delete aegis.exe.

Your databases are never touched. The folder %APPDATA%\Aegis (settings, the key custody file and
the list of approved browsers) is left on purpose: delete it by hand if you want it gone too.

More: docs\install-windows.md in the source tree.

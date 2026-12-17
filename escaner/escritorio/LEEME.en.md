# Tepantli for Windows: 5-step guide

Prototype (round 34). Not yet tested on a real Windows machine. Not signed.

**Your code never leaves your computer.** This app does not use the internet, does not update itself and sends no statistics.

## The 5 steps

1. **Unzip** `Tepantli-windows-amd64.zip` (right click, "Extract All"). You get a `Tepantli` folder. **Unzip inside your own user folder (Downloads or Documents), not in the root of the drive (C:) or in shared folders**, so nobody else on that computer can change the app's files. You do not need to install Python or anything else.
2. **Drag the folder you want to check** (your system's or your code's) and drop it on `Tepantli.bat`. If Windows says "Windows protected your PC" or "unknown publisher", it is because the app is not signed yet: choose "More info" and then "Run anyway" (only if you downloaded the zip from our page).
3. **Wait** a few seconds. Tepantli only reads the files; it changes nothing. It saves the result in a `.pqc` folder inside the folder you checked.
4. **See your traffic light.** The dashboard opens in your browser (green, yellow or red), with a plain sentence and what to do about each finding. The dashboard is files on your computer; it is not a web page on the internet.
5. **Approve fixes (when there are any).** Drag the same folder onto `Tepantli-aprobar.bat`. The screen to approve or reject fixes opens at a local address (127.x.x.x) that only exists on your computer. That address works once and expires in 2 minutes: do not share it. The screen closes by itself after 10 minutes without use.

## What it does not do

- It does not upload your code or your results anywhere.
- It does not look for updates: for a new version, you download another zip.
- The report is an inventory and a plan; it is not a certification or a guarantee of legal compliance.

If something fails, Tepantli leaves the details in `ultimo-error.txt`, inside the `Tepantli` folder.

Licenses: `LICENSE` and `NOTICE` (Tepantli, Apache-2.0) and `THIRD_PARTY_NOTICES.txt` (Python, PSF; cryptography, Apache-2.0 or BSD-3-Clause; cffi and pycparser).

Spanish: see `LEEME.txt`.

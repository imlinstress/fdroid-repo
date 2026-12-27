# imlinstress F-Droid Repo

A signed, F-Droid-compatible app repository hosted on GitHub Pages.

- Repository URL: `https://imlinstress.github.io/fdroid-repo/fdroid/repo`
- Repository signing fingerprint (SHA-256): `111e905d7e021f202296c018142ed0811fc333902239283e44cd29631453e0c8`
- Add-repo link: https://imlinstress.github.io/fdroid-repo/fdroid/repo?fingerprint=111e905d7e021f202296c018142ed0811fc333902239283e44cd29631453e0c8

## Apps

| App | Package | Latest |
| --- | --- | --- |
| Open PDF Reader | `org.opensource.pdfreader` | 1.1.1 (versionCode 6) |

## Updating the repo

1. Copy the signed APK into `fdroid/repo/` named `<packageName>_<versionCode>.apk`.
2. Update `metadata/org.opensource.pdfreader.yml` with the new `versionName`, `versionCode` and commit.
3. Run `python3 scripts/gen_index.py` to rebuild and sign `index-v1.jar` and `index.jar`.
4. Commit and push to `main`, then publish the same commit to GitHub Pages with
   `git push origin main:gh-pages` (Pages currently serves the `gh-pages` branch root).

The repo signing key (`fdroid-repo.jks`) is kept private outside this repository; set
`FDROID_REPO_KEYSTORE`, `FDROID_REPO_ALIAS`, and `FDROID_REPO_PASS` if regenerating the index
on another machine.

`metadata/org.opensource.pdfreader.yml` also follows the `fdroiddata` build metadata format
for a future submission to the official F-Droid repository.

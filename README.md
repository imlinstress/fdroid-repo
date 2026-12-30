# imlinstress F-Droid Repo

A signed, F-Droid-compatible app repository hosted on GitHub Pages.

- Repository URL: `https://imlinstress.github.io/fdroid-repo/fdroid/repo`
- Repository signing fingerprint (SHA-256): `610c4b65a8dd74c42a1d3b64f2ade36a956587952a7465684de37f44b59490ea`
- Add-repo link: https://imlinstress.github.io/fdroid-repo/fdroid/repo?fingerprint=610c4b65a8dd74c42a1d3b64f2ade36a956587952a7465684de37f44b59490ea

**Note:** the previous repository index key (`111e905d…`) was lost, so the
index signing fingerprint changed. Existing subscribers must remove and re-add
the repository using the new link above. App APK signatures are unchanged, so
installed Open PDF Reader versions still upgrade in place.

## Apps

| App | Package | Latest |
| --- | --- | --- |
| Open PDF Reader | `org.opensource.pdfreader` | 1.3.1 (versionCode 17) |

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

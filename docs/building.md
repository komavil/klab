# klab: build from source

The appliance is made of two images: the base ([socle-immuable-debian](https://github.com/komavil/socle-immuable-debian)) and klab.

```sh
sudo appliance/build-appli.sh image <version> --socle <base files> --signature <GnuPG home>       # klab image
sudo appliance/build-appli.sh livrables <version> --socle <base files> --signature <GnuPG home>   # OVA, ISO, USB image
```

Docker image: `docker compose build` in `backend/`.

Tests:

```sh
cd backend && python -m pytest tests
python -m pytest appliance/tests tools/docs
```

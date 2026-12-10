# Catalog data

- `soc_mapping.csv`: 361 products (Elastic integration packages), each mapped to a SOC domain
  with a priority (Core, Supporting, Non-security). Package, product name, deprecation flag,
  collection type, data streams, sample file count and Elastic categories come from the package
  metadata of elastic/integrations at commit `7500e6561f49711a3e801cfc60e8dc80d80f8e4a` (the
  same commit as `../../samples/manifest.json`). The mapping to SOC domains (`soc_priority`,
  `soc_domain`, `mapping_basis`) was made by this project. The column describing the maintainer's
  local sample folder layout is left out.
- `families.yaml`: links a catalog product (Elastic package) to the `profile_family` of the
  library profiles that cover it. Products that are not listed have no profile (`samples_only`).

The product vendor is taken from the library profile when the product has one, otherwise it is
the first word of the product name (a short override table in `catalog.py` covers multi-word
vendors such as "Trend Micro").

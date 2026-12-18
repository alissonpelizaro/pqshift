# records-service (example)

A small, deliberately outdated service used in the PQShift documentation.
It stores long-lived citizen records, which is exactly the data that
harvest-now-decrypt-later attacks target.

```sh
pqshift scan examples/records-service
pqshift fix examples/records-service          # dry run
```

Nothing here is production code.

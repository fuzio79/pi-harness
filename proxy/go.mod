// Module path is NOT a fetch address: this is a `package main`, built from the
// local tree only, and nothing imports it. It is a plain identifier, chosen so
// the public snapshot does not carry a private-namespace hostname in a file
// that would otherwise look like a fetchable module.
module pi-harness/proxy

go 1.24

module example.gov/records

go 1.22 // expect: X25519

require (
	github.com/cloudflare/circl v1.6.1 // expect: github.com/cloudflare/circl
	github.com/golang-jwt/jwt/v5 v5.2.1 // expect: github.com/golang-jwt/jwt/v5
	golang.org/x/text v0.20.0
)

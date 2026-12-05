// SPDX-FileCopyrightText: 2026 Norca contributors
// SPDX-License-Identifier: Apache-2.0

package pki

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"net/url"
	"regexp"
	"strings"
	"time"
)

// Identity is the subject and the SANs of a certificate.
type Identity struct {
	CN string
	// Organization and OrganizationalUnit are the optional O and OU of the
	// leaf subject, next to the CN. Empty leaves the subject CN only. They
	// belong to the signer's identity: ParseCSR never takes them from a
	// request. Reusable compares them as sets (order, duplicates and
	// empty strings do not matter; empty strings are not issued). Each value is
	// its own RDN, in the order O, OU, CN.
	Organization       []string
	OrganizationalUnit []string
	DNS                []string
	IPs                []net.IP
	// SPIFFE is the SPIFFE ID (URI SAN); nil for none. A certificate carries
	// at most one, as SPIFFE and OpenZiti require.
	SPIFFE *url.URL
}

// ServerIdentity returns the identity of a server certificate.
//
// With verify_server_hostname the agents
// expect "server.<region>.norca" (helper/tlsutil/config.go, norca/rpc.go) and
// "client.<region>.norca" for clients (norca/util.go).
func ServerIdentity(region string, ips []string, extraDNS []string) Identity {
	cn := fmt.Sprintf("server.%s.norca", region)
	dnsSANs := []string{
		cn,
		fmt.Sprintf("*.server.%s.norca", region),
		fmt.Sprintf("*.%s.norca", region),
		"localhost",
		"*.norca.internal",
	}
	dnsSANs = append(dnsSANs, extraDNS...)
	return Identity{CN: cn, DNS: dnsSANs, IPs: parseIPs(append([]string{"127.0.0.1"}, ips...))}
}

// ClientIdentity returns the identity of a client certificate. It is
// IP-agnostic; the loopback names let the local CLI reach the client agent's
// HTTPS API with hostname verification.
func ClientIdentity(region string) Identity {
	cn := fmt.Sprintf("client.%s.norca", region)
	dnsSANs := []string{
		cn,
		fmt.Sprintf("*.client.%s.norca", region),
		"localhost",
	}
	return Identity{CN: cn, DNS: dnsSANs, IPs: parseIPs([]string{"127.0.0.1"})}
}

// WithSPIFFE returns the identity with a SPIFFE ID.
func (id Identity) WithSPIFFE(u *url.URL) Identity {
	id.SPIFFE = u
	return id
}

var (
	spiffeSegmentRe = regexp.MustCompile(`^[A-Za-z0-9._-]+$`)
	trustDomainRe   = regexp.MustCompile(`^[a-z0-9._-]+$`)
)

// TrustDomain returns spiffe://<domain> after checking the SPIFFE rules:
// lower case letters, digits, '.', '-' and '_'.
func TrustDomain(domain string) (*url.URL, error) {
	if !trustDomainRe.MatchString(domain) {
		return nil, fmt.Errorf("SPIFFE trust domain %q may only contain lower case letters, digits, '.', '-' and '_'", domain)
	}
	return &url.URL{Scheme: "spiffe", Host: domain}, nil
}

// SPIFFEID returns spiffe://<domain>/<segments...>.
func SPIFFEID(trustDomain *url.URL, segments ...string) (*url.URL, error) {
	for _, s := range segments {
		if !spiffeSegmentRe.MatchString(s) || s == "." || s == ".." {
			return nil, fmt.Errorf("SPIFFE path segment %q may only contain letters, digits, '.', '-' and '_'", s)
		}
	}
	return &url.URL{Scheme: "spiffe", Host: trustDomain.Host, Path: "/" + strings.Join(segments, "/")}, nil
}

// SPIFFEIDs returns the spiffe:// URI SANs of a certificate.
func SPIFFEIDs(cert *x509.Certificate) []string {
	var res []string
	for _, u := range cert.URIs {
		if u.Scheme == "spiffe" {
			res = append(res, u.String())
		}
	}
	return res
}

// Issue signs a leaf certificate (server and client auth) for the identity.
func (ca *CertificateAuthority) Issue(id Identity, validYears int) (*CertificateBundle, error) {
	return ca.sign(leafTemplate(id), validYears)
}

// IssueFor signs a leaf certificate (server and client auth) for the
// identity, valid for the duration but never beyond the certificate of the
// CA: a leaf does not outlive the CA that signed it. The node scaling
// operator issues the certificates of the nodes it creates this way, with the
// node CA of the region.
func (ca *CertificateAuthority) IssueFor(id Identity, validity time.Duration) (*CertificateBundle, error) {
	notAfter, err := ca.leafEnd(validity)
	if err != nil {
		return nil, err
	}
	return ca.signUntil(leafTemplate(id), notAfter)
}

// IssueForKey is IssueFor for a key the holder made itself: only its public
// key comes to the CA, so the bundle has no KeyPEM. A node that joins with
// norca-join sends a certificate request (see ParseCSR) and keeps its key.
func (ca *CertificateAuthority) IssueForKey(id Identity, pub crypto.PublicKey, validity time.Duration) (*CertificateBundle, error) {
	if err := checkPublicKey(pub); err != nil {
		return nil, err
	}
	notAfter, err := ca.leafEnd(validity)
	if err != nil {
		return nil, err
	}
	certPEM, err := ca.signKeyUntil(leafTemplate(id), pub, notAfter)
	if err != nil {
		return nil, err
	}
	return &CertificateBundle{CertPEM: certPEM, CAPEM: ca.CertPEM}, nil
}

// leafEnd is the end of a leaf of the validity: never beyond the CA.
func (ca *CertificateAuthority) leafEnd(validity time.Duration) (time.Time, error) {
	if validity <= 0 {
		return time.Time{}, fmt.Errorf("the validity must be positive, got %s", validity)
	}
	notAfter := time.Now().Add(validity)
	if caEnd := ca.Certificate.NotAfter; notAfter.After(caEnd) {
		notAfter = caEnd
	}
	return notAfter, nil
}

// leafTemplate is a leaf certificate (server and client auth) of the identity.
func leafTemplate(id Identity) *x509.Certificate {
	orgs, units := nonEmpty(id.Organization), nonEmpty(id.OrganizationalUnit)
	template := &x509.Certificate{
		Subject:     pkix.Name{CommonName: id.CN, Organization: orgs, OrganizationalUnit: units},
		KeyUsage:    x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		DNSNames:    id.DNS,
		IPAddresses: id.IPs,
	}
	if len(orgs) > 0 || len(units) > 0 {
		// pkix.Name packs the values of one type into a single multi-valued
		// RDN; peers that match a DN string expect one RDN per value, in the
		// order O, OU, CN.
		template.RawSubject = subjectDER(orgs, units, id.CN)
	}
	if id.SPIFFE != nil {
		template.URIs = []*url.URL{id.SPIFFE}
	}
	return template
}

var (
	oidOrganization       = asn1.ObjectIdentifier{2, 5, 4, 10}
	oidOrganizationalUnit = asn1.ObjectIdentifier{2, 5, 4, 11}
	oidCommonName         = asn1.ObjectIdentifier{2, 5, 4, 3}
)

// subjectDER encodes the subject with one RDN per value: O, OU, then CN.
func subjectDER(orgs, units []string, cn string) []byte {
	var seq pkix.RDNSequence
	add := func(oid asn1.ObjectIdentifier, v string) {
		seq = append(seq, pkix.RelativeDistinguishedNameSET{{Type: oid, Value: v}})
	}
	for _, o := range orgs {
		add(oidOrganization, o)
	}
	for _, u := range units {
		add(oidOrganizationalUnit, u)
	}
	if cn != "" {
		add(oidCommonName, cn)
	}
	der, err := asn1.Marshal(seq)
	if err != nil {
		panic(err) // strings and OIDs always marshal
	}
	return der
}

// nonEmpty returns a copy of the values without the empty strings, nil for none.
func nonEmpty(in []string) []string {
	var out []string
	for _, v := range in {
		if v != "" {
			out = append(out, v)
		}
	}
	return out
}

// IssueIntermediate signs an intermediate CA, e.g. for the PKI of OpenZiti:
// its controllers and routers then chain up to the cluster CA. maxPathLen is
// the number of CA levels allowed below it; the trust domain, if any, is its
// URI SAN, where OpenZiti looks for it.
func (ca *CertificateAuthority) IssueIntermediate(cn string, validYears, maxPathLen int, trustDomain *url.URL) (*CertificateBundle, error) {
	template := &x509.Certificate{
		Subject:        pkix.Name{CommonName: cn, Organization: ca.Certificate.Subject.Organization},
		IsCA:           true,
		KeyUsage:       x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature,
		MaxPathLen:     maxPathLen,
		MaxPathLenZero: maxPathLen == 0,
	}
	if trustDomain != nil {
		template.URIs = []*url.URL{trustDomain}
	}
	return ca.sign(template, validYears)
}

var regionRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*$`)

// NoSPIFFEURIDomain is the URI constraint of a node CA of a cluster without
// SPIFFE: no certificate it signs may carry a URI SAN.
const NoSPIFFEURIDomain = "no-spiffe.invalid"

// IssueNodeCA signs the intermediate CA with which an operator issues the
// client certificates of the nodes it creates (autoscaling), so that the
// private key of the cluster CA stays with the deployer.
//
// The intermediate signs leaves only (path length 0) and is limited by name
// constraints to exactly what ClientIdentity puts into a node certificate:
// the DNS names client.<region>.norca (and its subdomains) and localhost, the
// address 127.0.0.1, and, with SPIFFE, URIs of the trust domain. It cannot
// issue a server certificate (server.<region>.norca), a certificate of
// another region, or a foreign name, address or trust domain. It is limited
// to server and client authentication.
//
// validity is how long the node CA lives. There is no revocation: the servers
// trust the cluster CA, so a new node CA does not end the validity of an older
// one, and the certificates a stolen key signs stay valid until the node CA
// itself expires. The validity is therefore the bound on a compromise, and it
// is given in time, not in years. It cannot reach beyond the cluster CA.
func (ca *CertificateAuthority) IssueNodeCA(cn, region string, validity time.Duration, trustDomain *url.URL) (*CertificateBundle, error) {
	if !regionRe.MatchString(region) {
		return nil, fmt.Errorf("region %q may only contain letters, digits, '.', '-' and '_'", region)
	}
	if validity <= 0 {
		return nil, fmt.Errorf("the validity of the node CA must be positive")
	}
	notAfter := time.Now().Add(validity)
	if notAfter.After(ca.Certificate.NotAfter) {
		return nil, fmt.Errorf("the cluster CA expires on %s, before the node CA would (%s)",
			ca.Certificate.NotAfter.Format("2006-01-02"), notAfter.Format("2006-01-02"))
	}
	uriDomain := NoSPIFFEURIDomain
	if trustDomain != nil {
		uriDomain = trustDomain.Host
	}
	template := &x509.Certificate{
		Subject:                     pkix.Name{CommonName: cn, Organization: ca.Certificate.Subject.Organization},
		IsCA:                        true,
		KeyUsage:                    x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		ExtKeyUsage:                 []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		MaxPathLen:                  0,
		MaxPathLenZero:              true,
		PermittedDNSDomainsCritical: true,
		PermittedDNSDomains:         []string{fmt.Sprintf("client.%s.norca", region), "localhost"},
		PermittedIPRanges:           []*net.IPNet{{IP: net.IPv4(127, 0, 0, 1), Mask: net.CIDRMask(32, 32)}},
		PermittedURIDomains:         []string{uriDomain},
	}
	return ca.signUntil(template, notAfter)
}

func (ca *CertificateAuthority) sign(template *x509.Certificate, validYears int) (*CertificateBundle, error) {
	return ca.signUntil(template, time.Now().AddDate(validYears, 0, 0))
}

func (ca *CertificateAuthority) signUntil(template *x509.Certificate, notAfter time.Time) (*CertificateBundle, error) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	certPEM, err := ca.signKeyUntil(template, &priv.PublicKey, notAfter)
	if err != nil {
		return nil, err
	}
	keyBytes, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		return nil, err
	}
	return &CertificateBundle{
		CertPEM: certPEM,
		KeyPEM:  pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyBytes}),
		CAPEM:   ca.CertPEM,
	}, nil
}

// signKeyUntil signs the template for the public key and returns the PEM of
// the certificate.
func (ca *CertificateAuthority) signKeyUntil(template *x509.Certificate, pub crypto.PublicKey, notAfter time.Time) ([]byte, error) {
	serialNumberLimit := new(big.Int).Lsh(big.NewInt(1), 128)
	serial, err := rand.Int(rand.Reader, serialNumberLimit)
	if err != nil {
		return nil, err
	}
	template.SerialNumber = serial
	template.NotBefore = time.Now().Add(-1 * time.Hour)
	template.NotAfter = notAfter
	template.BasicConstraintsValid = true

	derBytes, err := x509.CreateCertificate(rand.Reader, template, ca.Certificate, pub, ca.PrivateKey)
	if err != nil {
		return nil, fmt.Errorf("failed to sign certificate: %w", err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: derBytes}), nil
}

func parseIPs(raw []string) []net.IP {
	var res []net.IP
	seen := map[string]bool{}
	for _, r := range raw {
		if ip := net.ParseIP(r); ip != nil && !seen[ip.String()] {
			seen[ip.String()] = true
			res = append(res, ip)
		}
	}
	return res
}

// Reusable reports whether an existing certificate was issued by this CA,
// carries at least the wanted names and exactly the wanted SPIFFE ID, and
// stays valid for minValidity. Its subject Organization and
// OrganizationalUnit must equal those of the identity as sets, so a
// certificate issued before these fields existed is reusable for an identity
// that sets neither. Reusing it keeps apply idempotent: an
// unchanged certificate does not restart the agent.
func (ca *CertificateAuthority) Reusable(certPEM []byte, id Identity, minValidity time.Duration) bool {
	block, _ := pem.Decode(certPEM)
	if block == nil {
		return false
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return false
	}
	pool := x509.NewCertPool()
	pool.AddCert(ca.Certificate)
	if _, err := cert.Verify(x509.VerifyOptions{
		Roots:     pool,
		DNSName:   id.CN,
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
	}); err != nil {
		return false
	}
	if time.Until(cert.NotAfter) < minValidity {
		return false
	}
	have := map[string]bool{}
	for _, d := range cert.DNSNames {
		have[d] = true
	}
	for _, d := range id.DNS {
		if !have[d] {
			return false
		}
	}
	haveIP := map[string]bool{}
	for _, ip := range cert.IPAddresses {
		haveIP[ip.String()] = true
	}
	for _, ip := range id.IPs {
		if !haveIP[ip.String()] {
			return false
		}
	}
	if !sameSet(cert.Subject.Organization, id.Organization) ||
		!sameSet(cert.Subject.OrganizationalUnit, id.OrganizationalUnit) {
		return false
	}
	want := ""
	if id.SPIFFE != nil {
		want = id.SPIFFE.String()
	}
	return strings.Join(SPIFFEIDs(cert), " ") == want
}

// sameSet reports whether a and b hold the same strings, ignoring order,
// duplicates and empty strings.
func sameSet(a, b []string) bool {
	set := map[string]bool{}
	for _, v := range nonEmpty(a) {
		set[v] = true
	}
	seen := map[string]bool{}
	for _, v := range nonEmpty(b) {
		if !set[v] {
			return false
		}
		seen[v] = true
	}
	return len(seen) == len(set)
}

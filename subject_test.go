// SPDX-FileCopyrightText: 2026 Norca contributors
// SPDX-License-Identifier: Apache-2.0

package pki

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"slices"
	"testing"
	"time"
)

func subjectCA(t *testing.T) *CertificateAuthority {
	t.Helper()
	ca, err := NewCA("test", 1, nil)
	if err != nil {
		t.Fatal(err)
	}
	return ca
}

func TestLeafSubjectCarriesOrganizationAndUnit(t *testing.T) {
	ca := subjectCA(t)
	id := ClientIdentity("eu")
	id.Organization = []string{"Acme"}
	id.OrganizationalUnit = []string{"libvirt", "migration"}

	b, err := ca.IssueFor(id, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	cert := parse(t, b.CertPEM)
	if !slices.Equal(cert.Subject.Organization, id.Organization) ||
		!slices.Equal(cert.Subject.OrganizationalUnit, id.OrganizationalUnit) {
		t.Fatalf("subject = %v", cert.Subject)
	}
	if cert.Subject.CommonName != id.CN {
		t.Fatalf("CN = %q", cert.Subject.CommonName)
	}
	want := []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth}
	if !slices.Equal(cert.ExtKeyUsage, want) {
		t.Fatalf("EKU = %v", cert.ExtKeyUsage)
	}

	// Issue builds the same leaf.
	b, err = ca.Issue(id, 1)
	if err != nil {
		t.Fatal(err)
	}
	cert = parse(t, b.CertPEM)
	if !slices.Equal(cert.Subject.Organization, id.Organization) ||
		!slices.Equal(cert.Subject.OrganizationalUnit, id.OrganizationalUnit) ||
		!slices.Equal(cert.ExtKeyUsage, want) {
		t.Fatalf("Issue: subject = %v, EKU = %v", cert.Subject, cert.ExtKeyUsage)
	}
}

func TestLeafSubjectWithoutOrganizationIsCNOnly(t *testing.T) {
	ca := subjectCA(t)
	id := ClientIdentity("eu")
	wantRaw, err := asn1.Marshal(pkix.Name{CommonName: id.CN}.ToRDNSequence())
	if err != nil {
		t.Fatal(err)
	}
	b1, err := ca.Issue(id, 1)
	if err != nil {
		t.Fatal(err)
	}
	b2, err := ca.IssueFor(id, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	for _, b := range []*CertificateBundle{b1, b2} {
		if got := parse(t, b.CertPEM).RawSubject; !slices.Equal(got, wantRaw) {
			t.Fatalf("RawSubject = %x, want %x", got, wantRaw)
		}
	}
}

func TestReusableComparesOrganizationAndUnit(t *testing.T) {
	ca := subjectCA(t)
	id := ClientIdentity("eu")
	id.Organization = []string{"Acme"}
	id.OrganizationalUnit = []string{"a", "b"}
	b, err := ca.IssueFor(id, time.Hour*24)
	if err != nil {
		t.Fatal(err)
	}
	if !ca.Reusable(b.CertPEM, id, time.Hour) {
		t.Fatal("equal subject not reusable")
	}
	// Sets: order and duplicates do not matter.
	same := id
	same.OrganizationalUnit = []string{"b", "a", "a"}
	if !ca.Reusable(b.CertPEM, same, time.Hour) {
		t.Fatal("same OU set in another order not reusable")
	}
	diffOU := id
	diffOU.OrganizationalUnit = []string{"a", "c"}
	if ca.Reusable(b.CertPEM, diffOU, time.Hour) {
		t.Fatal("different OU reused")
	}
	diffO := id
	diffO.Organization = []string{"Other"}
	if ca.Reusable(b.CertPEM, diffO, time.Hour) {
		t.Fatal("different O reused")
	}
	none := id
	none.Organization, none.OrganizationalUnit = nil, nil
	if ca.Reusable(b.CertPEM, none, time.Hour) {
		t.Fatal("certificate with O/OU reused for an identity without")
	}
}

func TestReusableOldCertificateWithoutOrganization(t *testing.T) {
	ca := subjectCA(t)
	id := ServerIdentity("eu", []string{"10.0.0.1"}, nil)
	b, err := ca.Issue(id, 1) // subject is CN only, as before the fields existed
	if err != nil {
		t.Fatal(err)
	}
	if !ca.Reusable(b.CertPEM, id, time.Hour) {
		t.Fatal("old-style certificate not reusable")
	}
	withOU := id
	withOU.OrganizationalUnit = []string{"x"}
	if ca.Reusable(b.CertPEM, withOU, time.Hour) {
		t.Fatal("old-style certificate reused for an identity with an OU")
	}
}

// The DN a libvirt peer matches is built from the DER order of the subject:
// O, OU, CN, one RDN per value.
func TestLeafSubjectRDNOrder(t *testing.T) {
	ca := subjectCA(t)
	id := ClientIdentity("eu")
	id.Organization = []string{"Acme", "Beta"}
	id.OrganizationalUnit = []string{"u1", "u2"}
	b, err := ca.IssueFor(id, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	var seq pkix.RDNSequence
	if rest, err := asn1.Unmarshal(parse(t, b.CertPEM).RawSubject, &seq); err != nil || len(rest) != 0 {
		t.Fatalf("subject: %v, rest %d", err, len(rest))
	}
	var got []string
	for _, rdn := range seq {
		if len(rdn) != 1 {
			t.Fatalf("RDN with %d values: %v", len(rdn), rdn)
		}
		got = append(got, rdn[0].Type.String()+"="+rdn[0].Value.(string))
	}
	want := []string{"2.5.4.10=Acme", "2.5.4.10=Beta", "2.5.4.11=u1", "2.5.4.11=u2", "2.5.4.3=" + id.CN}
	if !slices.Equal(got, want) {
		t.Fatalf("RDN order = %v, want %v", got, want)
	}
}

func TestEmptyOrganizationValuesAreIgnored(t *testing.T) {
	ca := subjectCA(t)
	id := ClientIdentity("eu")
	id.Organization = []string{""}
	id.OrganizationalUnit = []string{"", ""}
	b, err := ca.Issue(id, 1)
	if err != nil {
		t.Fatal(err)
	}
	cert := parse(t, b.CertPEM)
	wantRaw, _ := asn1.Marshal(pkix.Name{CommonName: id.CN}.ToRDNSequence())
	if !slices.Equal(cert.RawSubject, wantRaw) {
		t.Fatalf("subject = %v", cert.Subject)
	}
	if !ca.Reusable(b.CertPEM, ClientIdentity("eu"), time.Hour) || !ca.Reusable(b.CertPEM, id, time.Hour) {
		t.Fatal("[\"\"] and nil are not equal")
	}
	withO := ClientIdentity("eu")
	withO.Organization = []string{"", "Acme"}
	b, err = ca.Issue(withO, 1)
	if err != nil {
		t.Fatal(err)
	}
	if got := parse(t, b.CertPEM).Subject.Organization; !slices.Equal(got, []string{"Acme"}) {
		t.Fatalf("O = %q", got)
	}
}

func TestIssueForKeyWithOrganization(t *testing.T) {
	ca := subjectCA(t)
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	id := ClientIdentity("eu")
	id.Organization = []string{"Acme"}
	id.OrganizationalUnit = []string{"libvirt"}
	b, err := ca.IssueForKey(id, &key.PublicKey, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	cert := parse(t, b.CertPEM)
	if !slices.Equal(cert.Subject.Organization, id.Organization) ||
		!slices.Equal(cert.Subject.OrganizationalUnit, id.OrganizationalUnit) {
		t.Fatalf("subject = %v", cert.Subject)
	}
	if !ca.Reusable(b.CertPEM, id, time.Minute) {
		t.Fatal("not reusable for its own identity")
	}
}

// The signer chooses the names: O and OU of a request are not taken.
func TestCSROrganizationIsIgnored(t *testing.T) {
	ca := subjectCA(t)
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject: pkix.Name{CommonName: "evil", Organization: []string{"Evil"}, OrganizationalUnit: []string{"evil-ou"}},
	}, key)
	if err != nil {
		t.Fatal(err)
	}
	pub, err := ParseCSR(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}))
	if err != nil {
		t.Fatal(err)
	}
	b, err := ca.IssueForKey(ClientIdentity("eu"), pub, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	cert := parse(t, b.CertPEM)
	if len(cert.Subject.Organization) != 0 || len(cert.Subject.OrganizationalUnit) != 0 || cert.Subject.CommonName == "evil" {
		t.Fatalf("subject of the request taken: %v", cert.Subject)
	}
}

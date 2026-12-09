package vercmp

import "testing"

func TestEcosystemComparators(t *testing.T) {
	if CompareOpenSSH("10.0p1", "1.9p1") <= 0 || CompareOpenSSH("10.0p1", "9.9p1") <= 0 {
		t.Fatalf("OpenSSH 10.0p1 must be > 9.9p1 and 1.9p1")
	}
	if CompareOpenSSL("1.0.2z", "1.0.2za") >= 0 || CompareOpenSSL("1.0.2za", "1.1.1a") >= 0 {
		t.Fatalf("OpenSSL letter ordering failed")
	}
	if CompareDpkg("1:9.6p1-3ubuntu13.16", "1:9.6p1-3ubuntu13.3") <= 0 {
		t.Fatalf("dpkg revision ordering failed")
	}
	if CompareDpkg("1.0~rc1-1", "1.0-1") >= 0 {
		t.Fatalf("dpkg tilde pre-release ordering failed")
	}
	if CompareRPM("9.6p1-1.el9_4.2", "9.6p1-1.el9_4.1") <= 0 {
		t.Fatalf("rpm EVR ordering failed")
	}
	if CompareAPK("9.6_p1-r2", "9.6_p1-r1") <= 0 {
		t.Fatalf("apk revision ordering failed")
	}
	if CompareSemVer("1.2.3+build-1", "1.2.3") != 0 {
		t.Fatalf("semver build metadata with hyphen must be ignored")
	}
	if CompareSemVer("1.2.3-rc.1+build-2", "1.2.3") >= 0 {
		t.Fatalf("semver pre-release must sort before release")
	}
}

func FuzzDpkgRpmApkVerCmp(f *testing.F) {
	f.Add("1:9.6p1-3ubuntu13.16", "1:9.6p1-3ubuntu13.3")
	f.Fuzz(func(t *testing.T, a, b string) {
		_ = CompareDpkg(a, b)
		_ = CompareRPM(a, b)
		_ = CompareAPK(a, b)
		_ = CompareOpenSSH(a, b)
		_ = CompareOpenSSL(a, b)
	})
}

class Cmdi < Formula
  desc "High-performance command injection detection engine (rules as code)"
  homepage "https://github.com/lnanyue/cmdi"
  url "https://github.com/lnanyue/cmdi/archive/refs/tags/v4.0.0.tar.gz"
  sha256 "c6cc4ba1cefc62e05078ee5f0305dc15c74ac2cbd037d938927050cc3c6c7f09"
  license "MIT"

  def install
    system "make", "install", "PREFIX=#{prefix}"
  end

  test do
    ENV["CMDI_SELFTEST_TSV"] = "#{prefix}/share/cmdi/selftest.tsv"
    assert_match "4.0.0", shell_output("#{bin}/cmdi --version")
    assert_match "selftest: OK", shell_output("#{bin}/cmdi --selftest")
    result = shell_output("#{bin}/cmdi -e '127.0.0.1; cat /etc/passwd'")
    assert_match "HIGH", result
  end
end

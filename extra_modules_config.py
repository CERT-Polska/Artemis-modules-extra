import decouple


class ExtraModulesConfig:
    # This is the maximum number of correct certificate domain names to show when we show the
    # "The following addresses return SSL/TLS certificates for different domains" message.
    MAX_CERTIFICATE_NAMES_TO_SHOW = decouple.config("MAX_CERTIFICATE_NAMES_TO_SHOW", default=10, cast=int)

    # Subdomains where the SSL configuration shouldn't be checked.
    SUBDOMAINS_TO_SKIP_SSL_CHECKS = decouple.config(
        "SUBDOMAINS_TO_SKIP_SSL_CHECKS",
        default=",".join(
            [
                # Don't verify these, as they are misconfigured a lot of times because the users don't use them via HTTP.
                "autodiscover",
                "smtp",
                "ftp",
                "pop",
                "pop3",
                "imap",
                "mx",
                # The following often contains archived websites - at CERT PL we don't require them to have properly configured
                # SSL certificates.
                "old",
            ]
        ),
        cast=decouple.Csv(str),
    )

    # The minimum response length to report SSL problems. This is to skip reporting e.g. "<html>\n</html>" or other
    # non-interesting sites.
    SSL_CHECKS_MIN_RESPONSE_LENGTH = decouple.config(
        "SSL_CHECKS_MIN_RESPONSE_LENGTH",
        cast=int,
        default=50,
    )

    # List of CA issuers Common Names to be whitelisted. This is to skip reporting bad certificate authority for CA
    # that are not accepted by browsers but should not be reported.
    SSL_CHECKS_CA_ISSUER_WHITELIST = decouple.config(
        "SSL_CHECKS_CA_ISSUER_WHITELIST",
        cast=decouple.Csv(str),
        default="",
    )

    # Command-line options that will be passed to sqlmap
    SQLMAP_COMMAND_LINE_OPTIONS = decouple.config(
        "SQLMAP_COMMAND_LINE_OPTIONS",
        cast=decouple.Csv(str),
        default=",".join(
            [
                "--technique",
                "BU",
                "--skip-waf",
                "--skip-heuristics",
            ]
        ),
    )

    # Tamper scripts to be used by sqlmap (sqlmap will be executed once per tamper script + once without any)
    SQLMAP_TAMPER_SCRIPTS = decouple.config(
        "SQLMAP_TAMPER_SCRIPTS",
        cast=decouple.Csv(str),
        default=",".join(["chardoubleencode"]),
    )

    # Timeout counted in seconds, after which the what-vpn module terminates a connection and starts using the next sniffer.
    # Some of VPN gateways do not respond in any way to the HTTP(S) requests, so the timeout variable should be optimized in
    # order to avoid false negatives while not blocking the task for too long.
    WHATVPN_TIMEOUT_SECONDS = decouple.config(
        "WHATVPN_TIMEOUT_SECONDS",
        default="2",
    )

    # WPScan API key
    WPSCAN_API_KEY = decouple.config("WPSCAN_API_KEY", default=None)

    # Maximum crawling depth when discovering documents on a website.
    # Depth 1 means only the initial page is checked; depth 3 means links
    # are followed up to 3 levels deep.
    LEAK_SCANNER_CRAWL_DEPTH = decouple.config("LEAK_SCANNER_CRAWL_DEPTH", default=3, cast=int)

    # Maximum number of HTML pages to fetch while crawling for documents.
    LEAK_SCANNER_MAX_PAGES_TO_CRAWL = decouple.config("LEAK_SCANNER_MAX_PAGES_TO_CRAWL", default=1000, cast=int)

    # Maximum number of documents (PDFs, etc.) to download and scan per website.
    LEAK_SCANNER_MAX_DOCUMENTS_TO_CHECK = decouple.config("LEAK_SCANNER_MAX_DOCUMENTS_TO_CHECK", default=100, cast=int)

    # Maximum size of a single document to download for scanning (in bytes).
    LEAK_SCANNER_MAX_DOCUMENT_SIZE_BYTES = decouple.config(
        "LEAK_SCANNER_MAX_DOCUMENT_SIZE_BYTES", default=20 * 1024 * 1024, cast=int
    )

    # Maximum number of files to check inside a single ZIP archive. Archives with more
    # files are only partially checked.
    LEAK_SCANNER_MAX_FILES_IN_ARCHIVE = decouple.config("LEAK_SCANNER_MAX_FILES_IN_ARCHIVE", default=100, cast=int)

    # Maximum total size of the files unpacked from a single ZIP archive (in bytes). This,
    # together with LEAK_SCANNER_MAX_DOCUMENT_SIZE_BYTES applied to each unpacked file,
    # protects the scanner from decompression bombs.
    LEAK_SCANNER_MAX_ARCHIVE_UNPACKED_SIZE_BYTES = decouple.config(
        "LEAK_SCANNER_MAX_ARCHIVE_UNPACKED_SIZE_BYTES", default=100 * 1024 * 1024, cast=int
    )

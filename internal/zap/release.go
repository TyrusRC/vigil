package zap

// The ZAP release vigil works with. The rule lists in rules.go were made for the
// add-ons in this archive, so another version is not used. To update: change
// these constants from the GitHub release, then review rules.go against
// `ascan/view/scanners` and `pscan/view/scanners`.
const (
	// Version is the pinned ZAP version.
	Version = "2.17.1"
	// archiveURL is the "Core" package: the same Java archive for every
	// operating system, without browsers.
	archiveURL    = "https://github.com/zaproxy/zaproxy/releases/download/v2.17.1/ZAP_2.17.1_Core.zip"
	archiveSHA256 = "2701b3e6b2df74d6c68af6aa3a1bbe0185eb3ba56c304fd48e921c4beefa5070"
	archiveSize   = 110391440
	// archiveRoot is the directory inside the archive, jarName the program in it.
	archiveRoot = "ZAP_2.17.1"
	jarName     = "zap-2.17.1.jar"

	// MinJava is the oldest Java major version ZAP runs on.
	MinJava = 17
)

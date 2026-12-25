package scanner

import (
	"context"
	"errors"
	"fmt"
	"os"

	"github.com/TyrusRC/vigil/internal/detection/adminpath"
	"github.com/TyrusRC/vigil/internal/detection/apioverexpose"
	"github.com/TyrusRC/vigil/internal/detection/apispec"
	"github.com/TyrusRC/vigil/internal/detection/apiversion"
	"github.com/TyrusRC/vigil/internal/detection/auth"
	"github.com/TyrusRC/vigil/internal/detection/authbypass403"
	"github.com/TyrusRC/vigil/internal/detection/behavior"
	"github.com/TyrusRC/vigil/internal/detection/cachedeception"
	"github.com/TyrusRC/vigil/internal/detection/cachekey"
	"github.com/TyrusRC/vigil/internal/detection/cachepoisoning"
	"github.com/TyrusRC/vigil/internal/detection/cloud"
	"github.com/TyrusRC/vigil/internal/detection/cmdi"
	"github.com/TyrusRC/vigil/internal/detection/contenttype"
	"github.com/TyrusRC/vigil/internal/detection/cookietoss"
	"github.com/TyrusRC/vigil/internal/detection/cors"
	"github.com/TyrusRC/vigil/internal/detection/crlf"
	"github.com/TyrusRC/vigil/internal/detection/cspaudit"
	"github.com/TyrusRC/vigil/internal/detection/cspt"
	"github.com/TyrusRC/vigil/internal/detection/csrf"
	"github.com/TyrusRC/vigil/internal/detection/cssinj"
	"github.com/TyrusRC/vigil/internal/detection/csti"
	"github.com/TyrusRC/vigil/internal/detection/csvinj"
	"github.com/TyrusRC/vigil/internal/detection/dataexposure"
	"github.com/TyrusRC/vigil/internal/detection/depconfusion"
	"github.com/TyrusRC/vigil/internal/detection/deser"
	"github.com/TyrusRC/vigil/internal/detection/dnsrebinding"
	"github.com/TyrusRC/vigil/internal/detection/domclobber"
	"github.com/TyrusRC/vigil/internal/detection/emailinj"
	"github.com/TyrusRC/vigil/internal/detection/exposure"
	"github.com/TyrusRC/vigil/internal/detection/fileupload"
	"github.com/TyrusRC/vigil/internal/detection/graphql"
	"github.com/TyrusRC/vigil/internal/detection/graphqladvanced"
	"github.com/TyrusRC/vigil/internal/detection/graphqldos"
	"github.com/TyrusRC/vigil/internal/detection/grpcreflect"
	"github.com/TyrusRC/vigil/internal/detection/h2reset"
	"github.com/TyrusRC/vigil/internal/detection/headerinj"
	"github.com/TyrusRC/vigil/internal/detection/hosthdr"
	"github.com/TyrusRC/vigil/internal/detection/hpp"
	"github.com/TyrusRC/vigil/internal/detection/htmlinj"
	"github.com/TyrusRC/vigil/internal/detection/http2advanced"
	"github.com/TyrusRC/vigil/internal/detection/http2desync"
	"github.com/TyrusRC/vigil/internal/detection/http2race"
	"github.com/TyrusRC/vigil/internal/detection/idor"
	"github.com/TyrusRC/vigil/internal/detection/iistilde"
	"github.com/TyrusRC/vigil/internal/detection/injection"
	"github.com/TyrusRC/vigil/internal/detection/jkuabuse"
	"github.com/TyrusRC/vigil/internal/detection/jndi"
	"github.com/TyrusRC/vigil/internal/detection/jsdep"
	"github.com/TyrusRC/vigil/internal/detection/jwt"
	"github.com/TyrusRC/vigil/internal/detection/jwtadvanced"
	"github.com/TyrusRC/vigil/internal/detection/ldap"
	"github.com/TyrusRC/vigil/internal/detection/lfi"
	"github.com/TyrusRC/vigil/internal/detection/loginj"
	"github.com/TyrusRC/vigil/internal/detection/longpwd"
	"github.com/TyrusRC/vigil/internal/detection/massassign"
	"github.com/TyrusRC/vigil/internal/detection/mfabypass"
	"github.com/TyrusRC/vigil/internal/detection/nosql"
	"github.com/TyrusRC/vigil/internal/detection/oauth"
	"github.com/TyrusRC/vigil/internal/detection/oauthflow"
	"github.com/TyrusRC/vigil/internal/detection/openapiexpose"
	"github.com/TyrusRC/vigil/internal/detection/openapisemantic"
	"github.com/TyrusRC/vigil/internal/detection/ormleak"
	"github.com/TyrusRC/vigil/internal/detection/paddingoracle"
	"github.com/TyrusRC/vigil/internal/detection/passwordreset"
	"github.com/TyrusRC/vigil/internal/detection/pathnorm"
	"github.com/TyrusRC/vigil/internal/detection/postmsg"
	"github.com/TyrusRC/vigil/internal/detection/promptinjection"
	"github.com/TyrusRC/vigil/internal/detection/protopollution"
	"github.com/TyrusRC/vigil/internal/detection/racecond"
	"github.com/TyrusRC/vigil/internal/detection/ratelimit"
	"github.com/TyrusRC/vigil/internal/detection/redirect"
	"github.com/TyrusRC/vigil/internal/detection/redos"
	"github.com/TyrusRC/vigil/internal/detection/rfi"
	"github.com/TyrusRC/vigil/internal/detection/samesitelax"
	"github.com/TyrusRC/vigil/internal/detection/samesitescript"
	"github.com/TyrusRC/vigil/internal/detection/samlinj"
	"github.com/TyrusRC/vigil/internal/detection/secheaders"
	"github.com/TyrusRC/vigil/internal/detection/secondorder"
	"github.com/TyrusRC/vigil/internal/detection/sessionfixation"
	"github.com/TyrusRC/vigil/internal/detection/sessionlifecycle"
	"github.com/TyrusRC/vigil/internal/detection/smuggling"
	"github.com/TyrusRC/vigil/internal/detection/sse"
	"github.com/TyrusRC/vigil/internal/detection/ssi"
	"github.com/TyrusRC/vigil/internal/detection/ssrf"
	"github.com/TyrusRC/vigil/internal/detection/ssti"
	"github.com/TyrusRC/vigil/internal/detection/stacktrace"
	"github.com/TyrusRC/vigil/internal/detection/storage"
	"github.com/TyrusRC/vigil/internal/detection/storageinj"
	"github.com/TyrusRC/vigil/internal/detection/subtakeover"
	"github.com/TyrusRC/vigil/internal/detection/tabnabbing"
	"github.com/TyrusRC/vigil/internal/detection/techstack"
	tlsdetect "github.com/TyrusRC/vigil/internal/detection/tls"
	"github.com/TyrusRC/vigil/internal/detection/tokenentropy"
	"github.com/TyrusRC/vigil/internal/detection/typeconfuse"
	"github.com/TyrusRC/vigil/internal/detection/typejuggling"
	"github.com/TyrusRC/vigil/internal/detection/verbtamper"
	"github.com/TyrusRC/vigil/internal/detection/wafdetect"
	"github.com/TyrusRC/vigil/internal/detection/webhooksig"
	"github.com/TyrusRC/vigil/internal/detection/ws"
	"github.com/TyrusRC/vigil/internal/detection/xfs"
	"github.com/TyrusRC/vigil/internal/detection/xpath"
	"github.com/TyrusRC/vigil/internal/detection/xsleaks"
	"github.com/TyrusRC/vigil/internal/detection/xslt"
	"github.com/TyrusRC/vigil/internal/detection/xss"
	"github.com/TyrusRC/vigil/internal/detection/xxe"
	"github.com/TyrusRC/vigil/internal/discovery"
	"github.com/TyrusRC/vigil/internal/headless"
	"github.com/TyrusRC/vigil/internal/http"
	"github.com/TyrusRC/vigil/internal/payloads/arginject"
	"github.com/TyrusRC/vigil/internal/payloads/esi"
	"github.com/TyrusRC/vigil/internal/payloads/fileops"
	"github.com/TyrusRC/vigil/internal/payloads/http3desync"
	"github.com/TyrusRC/vigil/internal/payloads/javareflect"
	"github.com/TyrusRC/vigil/internal/payloads/nodejsinject"
	"github.com/TyrusRC/vigil/internal/payloads/phpinject"
	"github.com/TyrusRC/vigil/internal/payloads/rscinject"
	"github.com/TyrusRC/vigil/internal/payloads/solrinject"
	"github.com/TyrusRC/vigil/internal/payloads/vhost"
	"github.com/TyrusRC/vigil/internal/payloads/webauthn"
)

// initDetectors instantiates every per-target detector and attaches it to
// s. Called once during NewInternalScanner. Detectors with target-scoped
// constructors (http2advanced, http2desync, h2reset) get a placeholder
// here and are lazily replaced per scan in their test* helpers.
func (s *InternalScanner) initDetectors(httpClient *http.Client, config *InternalScanConfig, techDetector *techstack.Detector) {
	s.client = httpClient
	// infraClient is an unscoped clone for the detectors that legitimately reach
	// hosts other than the scan target — cloud storage buckets, subdomain-takeover
	// candidates, and the public npm registry. It shares the rate limit but
	// carries no credentials, because its requests go to third parties.
	infraClient := httpClient.Anonymous().WithScope(nil)
	s.infraClient = infraClient
	// std and anonymousStd put the detectors written against net/http behind the
	// same scope, rate limit, proxy and identity as everything else. Never hand
	// a detector a plain net/http client.
	std := httpClient.StdClient()
	anonymousStd := httpClient.AnonymousStdClient()
	s.sqliDetector = injection.NewSQLiDetector()
	if config.Verbose {
		s.sqliDetector.Verbose = true
	}
	s.xssDetector = xss.New(httpClient)
	s.cmdiDetector = cmdi.New(httpClient)
	s.ssrfDetector = ssrf.New(httpClient)
	s.lfiDetector = lfi.New(httpClient)
	s.xxeDetector = xxe.New(httpClient)
	s.techDetector = techDetector
	s.nosqlDetector = nosql.New(httpClient)
	s.sstiDetector = ssti.New(httpClient)
	s.idorDetector = idor.New(httpClient)
	s.jwtDetector = jwt.NewDetector()
	s.redirectDetector = redirect.New(httpClient)
	s.corsDetector = cors.New(httpClient)
	s.crlfDetector = crlf.New(httpClient)
	s.ldapDetector = ldap.New(httpClient)
	s.xpathDetector = xpath.New(httpClient)
	s.headerInjDetector = headerinj.New(httpClient)
	s.cstiDetector = csti.New(httpClient)
	s.rfiDetector = rfi.New(httpClient)
	s.jndiDetector = jndi.New(httpClient)
	s.secHeadersDetector = secheaders.New(httpClient)
	s.exposureDetector = exposure.New(httpClient)
	s.cloudDetector = cloud.New(infraClient)
	s.subTakeoverDetector = subtakeover.New(infraClient)
	s.tlsAnalyzer = tlsdetect.New(httpClient)
	s.authDetector = auth.New(httpClient)
	s.graphqlDetector = graphql.New(httpClient)
	s.smugglingDetector = smuggling.NewDetector()
	s.behaviorDetector = behavior.New(httpClient)
	s.logInjDetector = loginj.New(httpClient)
	s.fileUploadDetector = fileupload.New(httpClient)
	s.verbTamperDetector = verbtamper.New(httpClient)
	s.pathNormDetector = pathnorm.New(httpClient)
	s.raceCondDetector = racecond.New(httpClient)
	s.csvInjDetector = csvinj.New(httpClient)
	s.wsDetector = ws.New(httpClient)
	s.hostHdrDetector = hosthdr.New(httpClient)
	s.oauthDetector = oauth.New(httpClient)
	s.jsdepDetector = jsdep.New(httpClient, config.NVDAPIKey)
	s.dataExposureDetector = dataexposure.New(httpClient)
	s.adminPathDetector = adminpath.New(httpClient)
	s.apiVersionDetector = apiversion.New(httpClient)
	s.rateLimitDetector = ratelimit.New(httpClient)
	s.apiSpecRunner = apispec.NewRunner(httpClient)
	s.contentTypeDetector = contenttype.New(httpClient)
	s.sseDetector = sse.New(httpClient)
	s.grpcReflectDetector = grpcreflect.New(httpClient)
	s.h2ResetDetector = h2reset.New()
	s.csrfDetector = csrf.New(httpClient)
	s.tabnabbingDetector = tabnabbing.New(httpClient)
	s.csptDetector = cspt.New(httpClient)
	s.redosDetector = redos.New(httpClient)
	s.promptInjDetector = promptinjection.New(httpClient)
	s.xsltDetector = xslt.New(httpClient)
	s.samlInjDetector = samlinj.New(httpClient)
	s.ormLeakDetector = ormleak.New(httpClient)
	s.typeJugglingDetector = typejuggling.New(httpClient)
	s.depConfusionDetector = depconfusion.New(httpClient, infraClient)
	s.tokenEntropyDetector = tokenentropy.New(httpClient)
	s.cacheDeceptionDetector = cachedeception.New(httpClient)
	s.cachePoisoningDetector = cachepoisoning.New(httpClient)
	s.cssInjDetector = cssinj.New(httpClient)
	s.deserDetector = deser.New(httpClient)
	s.domClobberDetector = domclobber.New(httpClient)
	s.emailInjDetector = emailinj.New(httpClient)
	s.hppDetector = hpp.New(httpClient)
	s.htmlInjDetector = htmlinj.New(httpClient)
	s.massAssignDetector = massassign.New(httpClient)
	s.protoPollutionDetector = protopollution.New(httpClient)
	s.secondOrderDetector = secondorder.New(httpClient)
	s.storedXSSDetector = xss.NewStoredDetector(httpClient)
	s.ssiDetector = ssi.New(httpClient)
	s.storageDetector = storage.New(anonymousStd)
	s.passwordResetDetector = passwordreset.New(httpClient)
	s.sessionLifecycleDetector = sessionlifecycle.New(httpClient)
	s.oauthFlowDetector = oauthflow.New(httpClient)
	s.dnsRebindingDetector = dnsrebinding.New(httpClient)
	s.openAPISemanticDetector = openapisemantic.New(httpClient)
	// http2AdvancedDetector is target-scoped; lazily replaced per scan in
	// testHTTP2Advanced because http2advanced.New takes a target string,
	// not an *http.Client.
	s.http2AdvancedDetector = http2advanced.New("")
	s.sessionFixationDetector = sessionfixation.New(httpClient)
	s.stackTraceDetector = stacktrace.New(httpClient)
	s.mfaBypassDetector = mfabypass.New(httpClient)
	s.paddingOracleDetector = paddingoracle.New(httpClient)
	s.xsleaksDetector = xsleaks.New(httpClient)
	s.jwtAdvancedDetector = jwtadvanced.New(httpClient)
	s.graphqlAdvancedDetector = graphqladvanced.New(httpClient)
	s.http2DesyncDetector = http2desync.New()
	s.cachekeyDetector = cachekey.New(httpClient)
	s.authBypass403Detector = authbypass403.New(httpClient)
	s.http2RaceDetector = http2race.New(httpClient)
	s.graphqlDosDetector = graphqldos.New(httpClient)
	s.jkuAbuseDetector = jkuabuse.New(httpClient)
	s.sameSiteLaxDetector = samesitelax.New(httpClient)
	s.wafDetector = wafdetect.New(std)
	s.xfsDetector = xfs.New(std)
	s.iisTildeDetector = iistilde.New(std)
	s.sameSiteScriptDetector = samesitescript.New()
	s.longPwdDetector = longpwd.New(std)
	s.vhostDetector = vhost.New(std)
	s.esiDetector = esi.New(std)
	s.solrInjectDetector = solrinject.New(std)
	s.phpInjectDetector = phpinject.New(std)
	s.javaReflectDetector = javareflect.New(std)
	s.nodejsInjectDetector = nodejsinject.New(std)
	s.argInjectDetector = arginject.New(std)
	s.fileOpsDetector = fileops.New(std)
	s.rscInjectDetector = rscinject.New(std)
	s.webauthnDetector = webauthn.New(std)
	s.http3DesyncDetector = http3desync.New(std)
	s.cspAuditDetector = cspaudit.New(std)
	s.cookieTossDetector = cookietoss.New(anonymousStd)
	s.webhookSigDetector = webhooksig.New(std)
	s.typeConfuseDetector = typeconfuse.New(httpClient)
	s.apiOverexposeDetector = apioverexpose.New(httpClient)
	s.openapiExposeDetector = openapiexpose.New(httpClient)
	s.config = config
	s.confirmed = newConfirmedFindings()
}

// initDiscovery wires the discovery pipeline with every concrete
// discoverer. Called from NewInternalScanner when config.EnableDiscovery
// is true.
func (s *InternalScanner) initDiscovery(httpClient *http.Client) {
	pipeline := discovery.NewPipeline(httpClient)
	pipeline.Register(discovery.NewFormDiscoverer())
	pipeline.Register(discovery.NewCookieDiscoverer())
	pipeline.Register(discovery.NewHeaderDiscoverer())
	pipeline.Register(discovery.NewJSONBodyDiscoverer())
	pipeline.Register(discovery.NewPathSegmentDiscoverer())
	pipeline.Register(discovery.NewJSStorageDiscoverer())
	pipeline.Register(discovery.NewXMLBodyDiscoverer())
	pipeline.Register(discovery.NewRobotsSitemapDiscoverer().WithClient(httpClient))
	pipeline.Register(discovery.NewHTMLCommentDiscoverer())
	pipeline.Register(discovery.NewJSRouteDiscoverer().WithClient(httpClient))
	pipeline.Register(discovery.NewMultipartDiscoverer())
	pipeline.Register(discovery.NewOpenAPIDiscoverer().WithClient(httpClient))
	pipeline.Register(discovery.NewGraphQLIntrospectionDiscoverer().WithClient(httpClient))
	pipeline.Register(discovery.NewReflectedParamDiscoverer().WithClient(httpClient).WithDestructive(s.config != nil && s.config.AllowDestructive))
	pipeline.Register(discovery.NewJSFetchDiscoverer().WithClient(httpClient))
	pipeline.Register(discovery.NewJSAPIDiscoverer().WithClient(httpClient))
	s.discoveryPipeline = pipeline
}

// initHeadless brings up a shared headless-browser pool whenever any
// DOM-aware detector is enabled. On failure the relevant detectors stay nil,
// the runner skips them, and Scan reports the page as incomplete.
func (s *InternalScanner) initHeadless(config *InternalScanConfig) {
	maxBrowsers := config.HeadlessMaxBrowsers
	if maxBrowsers <= 0 {
		maxBrowsers = 3
	}
	poolConfig := headless.PoolConfig{
		MaxBrowsers:     maxBrowsers,
		NavigateTimeout: config.RequestTimeout,
		ExecPath:        config.ChromePath,
		Headless:        true,
		ProxyURL:        config.ProxyURL,
		Insecure:        config.Insecure,
		Guard:           s.guardBrowserRequest,
		NoDownload:      config.Safe,
	}
	if config.Safe {
		poolConfig.OnlyHosts = config.Scope.Hosts()
	}
	pool, poolErr := headless.NewPool(poolConfig)
	if poolErr != nil {
		s.headlessErr = poolErr
		if config.Verbose {
			fmt.Fprintf(os.Stderr, "[!] Headless browser unavailable: %v (DOM-aware detectors will be skipped)\n", poolErr)
		}
		return
	}
	s.headlessPool = pool
	if config.EnableStorageInj {
		s.storageInjDetector = storageinj.New(pool).WithVerbose(config.Verbose)
	}
	if config.EnablePostMsg {
		s.postMsgDetector = postmsg.New(pool).WithVerbose(config.Verbose)
	}
}

// guardBrowserRequest puts the browser behind the scan's scope and rate limit
// and gives its requests the scan's User-Agent and plain headers. The browser
// stays logged out: it cannot tell which host a credential is meant for.
//
// Scripts, styles, images and fonts load from other hosts too, or pages built
// from a CDN would not run; pages and API calls outside the scope do not. An
// excluded path (logout) is never loaded, and with Safe nothing out of scope is.
func (s *InternalScanner) guardBrowserRequest(ctx context.Context, rawURL string, asset bool) (map[string]string, error) {
	err := s.client.Allow(ctx, rawURL)
	if errors.Is(err, http.ErrOutOfScope) && asset && !s.config.Safe && !s.config.Scope.Excluded(rawURL) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return s.client.PublicIdentity(), nil
}

// needsHeadless reports whether any DOM-aware detector requires a
// shared headless browser pool.
func (c *InternalScanConfig) needsHeadless() bool {
	return c.EnableStorageInj || c.EnableDOMXSS ||
		c.EnableProtoPoll || c.EnableDOMRedirect ||
		c.EnablePostMsg || c.EnableSPACrawl
}

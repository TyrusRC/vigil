package discovery

import (
	"context"
	"net/url"
	"strconv"
	"strings"

	"github.com/TyrusRC/vigil/internal/core"
)

// extraQueryParams are tried as query parameters in addition to commonParams.
// Names are sent in batches, so a long list costs few requests.
var extraQueryParams = strings.Fields(`
uid pid gid cid sid aid eid tid oid user_id userid account account_id member
member_id customer customer_id order order_id orderid product product_id
item item_id itemid invoice doc doc_id document file_id filename filepath
folder root base base_url uri link href src dest destination continue
return_url returnurl return_to redirect_url redirect_uri forward out view_name
page_id pageid p post post_id article article_id news news_id cat cat_id
tag topic thread forum section module plugin theme skin style layout tpl
tmpl partial component widget keyword keywords term terms kw find lookup
where select table column field fields row report report_id export import
download upload attachment image img photo avatar media video proxy feed rss
api api_url endpoint service server backend webhook hook notify ping check
status state step stage flow process job task run do func function method
op operation act event cmdline arg args option options opt flag enable
disable show hide display preview print pdf xml json yaml csv config conf
settings setting env version v lang_code language country region city zip
currency price amount qty quantity total discount coupon promo code_id ref_id
referrer referer utm_source session session_id auth auth_token access_token
apikey secret hash sig signature nonce csrf otp pin pass passwd pwd login
logout register signup reset verify confirm activate invite role group
permission level priv is_admin profile_id owner author creator by
start_date end_date year month day time timestamp since until max min
per_page page_size pagesize skip top first last after before cursor
`)

const paramBatchSize = 20

// discoverQuery finds query parameters the target reacts to. Names go in
// batches, each with its own marker value; a batch that only changes the
// response without reflecting anything is split until the names are found.
func (r *ReflectedParamDiscoverer) discoverQuery(ctx context.Context, targetURL string) []core.Parameter {
	parsed, err := url.Parse(targetURL)
	if err != nil {
		return nil
	}
	existing := parsed.Query()
	var names []string
	seen := map[string]bool{}
	for _, list := range [][]string{commonParams, extraQueryParams} {
		for _, n := range list {
			if !seen[n] && !existing.Has(n) && r.sends(n) {
				seen[n] = true
				names = append(names, n)
			}
		}
	}

	send := func(batch []string, markers []string) (status int, body string, ok bool) {
		q := make([]string, len(batch))
		for i, n := range batch {
			q[i] = n + "=" + markers[i]
		}
		sep := "?"
		if parsed.RawQuery != "" {
			sep = "&"
		}
		base, _, _ := strings.Cut(targetURL, "#")
		resp, err := r.client.Get(ctx, base+sep+strings.Join(q, "&"))
		if err != nil {
			return 0, "", false
		}
		return resp.StatusCode, resp.Body, true
	}

	// Two names no application knows show what "ignored" looks like.
	status1, body1, ok1 := send([]string{"vgnone1"}, []string{"vgmark1q"})
	status2, body2, ok2 := send([]string{"vgnone2"}, []string{"vgmark2q"})
	if !ok1 || !ok2 {
		return nil
	}
	echoesAll := strings.Contains(body1, "vgmark1q")
	stable := status1 == status2 && abs(len(body1)-len(body2)) <= 10

	var found []core.Parameter
	add := func(name string) {
		found = append(found, core.Parameter{
			Name:      name,
			Location:  core.ParamLocationQuery,
			Type:      "string",
			SourceURL: targetURL,
		})
	}
	// A server that echoes the whole query string says nothing by reflecting.
	if echoesAll && !stable {
		return nil
	}

	var probe func(batch []string)
	probe = func(batch []string) {
		if ctx.Err() != nil || len(batch) == 0 {
			return
		}
		markers := make([]string, len(batch))
		for i := range batch {
			markers[i] = "vgl" + strconv.Itoa(i) + "q"
		}
		status, body, ok := send(batch, markers)
		if !ok {
			return
		}
		var rest []string
		reflected := false
		for i, n := range batch {
			if !echoesAll && strings.Contains(body, markers[i]) {
				add(n)
				reflected = true
				continue
			}
			rest = append(rest, n)
		}
		if reflected {
			probe(rest) // look again without the names that changed the page
			return
		}
		if echoesAll || !stable || (status == status1 && abs(len(body)-len(body1)) <= 10) {
			return
		}
		if len(batch) == 1 {
			add(batch[0])
			return
		}
		probe(batch[:len(batch)/2])
		probe(batch[len(batch)/2:])
	}
	for start := 0; start < len(names); start += paramBatchSize {
		probe(names[start:min(start+paramBatchSize, len(names))])
	}
	return found
}

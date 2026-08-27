package config

import (
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	"github.com/SobhanYasami/sqlex/internal/oast"
	"github.com/SobhanYasami/sqlex/internal/tamper"
	"github.com/SobhanYasami/sqlex/internal/throttle"
	"github.com/SobhanYasami/sqlex/internal/waf"
)

type Technique uint8

const (
	TechniqueBoolean Technique = 1 << iota
	TechniqueError
	TechniqueTime
	TechniqueOOB
)

func ParseTechniques(s string) Technique {
	var t Technique
	for _, c := range s {
		switch c {
		case 'B', 'b':
			t |= TechniqueBoolean
		case 'E', 'e':
			t |= TechniqueError
		case 'T', 't':
			t |= TechniqueTime
		case 'O', 'o':
			t |= TechniqueOOB
		}
	}
	return t
}

// Config is read-only after CLI parse. Passed by pointer everywhere.
type Config struct {
	URL         string
	Data        string
	Cookie      string
	Proxy       string
	Headers     http.Header
	Level       int
	MatchString string
	NotString   string
	Code        int
	TextOnly    bool
	Param       string // --test-parameter
	DBMS        string
	Prefix      string
	Suffix      string
	Technique   Technique
	Delay       time.Duration
	Timeout     time.Duration
	TimeSec     time.Duration
	Retry       int
	Threads     int
	FetchUsing  string
	// MaxPayloadLen caps the length of a rendered injection payload. Targets
	// that truncate the statement they build (PortSwigger's visible-error lab
	// cuts it at 95 characters) silently break any payload longer than the
	// budget, so anything over the cap is skipped rather than sent. 0 = no cap.
	MaxPayloadLen int
	SessionDir    string
	FlushSession  bool
	FreshQueries  bool
	Batch         bool
	SkipURLEnc    bool
	SafeChars     string
	ConfirmPL     bool // --confirm-payloads
	TestFilter    string
	IgnoreCode    []int
	IsJSON        bool
	IsXML         bool
	IsMultipart   bool
	RequestFile   string
	BulkFile      string
	ForceSSL      bool
	FollowRedir   *bool // nil = smart, true = always, false = never
	RandomAgent   bool
	MobileAgent   bool
	Verbose       int
	SQLShell      bool

	// -- evasion --
	Tamper      string // comma-separated tamper script names
	AutoTamper  bool   // pick a tamper chain from the detected WAF
	IdentifyWAF bool   // fingerprint the WAF and report it
	SkipWAF     bool   // skip WAF fingerprinting entirely
	Stealth     bool   // slow, jittered, IP-rotating request pacing
	Jitter      time.Duration
	RandomIP    bool // spoof client-IP headers on every request
	ListTampers bool

	// -- out-of-band --
	OAST        bool   // enable OOB technique via interactsh
	OASTServer  string // self-hosted interactsh server
	OASTToken   string // interactsh auth token
	OASTDomain  string // static collaborator domain (no polling)
	OASTTimeout time.Duration

	// -- second-order --
	SecondURL string // URL to fetch and evaluate after each injected request

	// -- reliability --
	TimeSamples int // baseline samples used to model response-time noise

	// -- output --
	OutputJSON string // JSONL findings file
	ReportFile string // markdown report path
	// Extraction requests
	GetBanner   bool
	CurrentUser bool
	CurrentDB   bool
	Hostname    bool
	GetDBs      bool
	GetTables   bool
	GetColumns  bool
	Dump        bool
	CountOnly   bool
	// UnionCols probes how many columns the vulnerable SELECT returns — the
	// first step of a UNION attack.
	UnionCols    bool
	UnionColsMax int
	// UnionChar finds which of those columns can carry a string back out —
	// the second step. UnionValue pins the string to a specific value when
	// something outside the tool has to recognise it.
	UnionChar  bool
	UnionValue string
	// UnionDump reads rows out through the UNION itself rather than by
	// inference — the third step, and the only one that returns data. Uses
	// Table and Columns.
	UnionDump  bool
	DB         string
	Table      string
	Columns    string
	StartLimit int
	StopLimit  int
}

func DefaultConfig() *Config {
	t := time.Duration(30) * time.Second
	ts := time.Duration(5) * time.Second
	return &Config{
		Level:       1,
		Technique:   TechniqueBoolean | TechniqueTime,
		Timeout:     t,
		TimeSec:     ts,
		Retry:       3,
		Code:        200,
		Verbose:     1,
		TimeSamples: 3,
		OASTTimeout: 25 * time.Second,
	}
}

// RunState holds mutable runtime state. Never copied by value.
type RunState struct {
	mu              sync.RWMutex
	Backend         string
	Vectors         map[string]string // "boolean_vector","error_vector","time_vector"
	Base            interface{}       // *request.HTTPResponse — interface to avoid import cycle
	Attack01        interface{}       // *request.HTTPResponse — known-false page
	Attack00        interface{}       // *request.HTTPResponse — known-true page
	ReqCounter      atomic.Int64
	InjCounter      atomic.Int64
	ReadTOCounter   atomic.Int64
	IsString        bool
	IsJSON          bool
	IsXML           bool
	IsMultipart     bool
	TextOnly        bool
	MatchRatio      float64
	BoolCheckOnCT   bool
	MatchRatioCheck bool
	Cases           []string
	Prioritize      bool
	RandomAgentHdr  http.Header

	// Tamper is the resolved payload-mutation chain (may be empty).
	Tamper *tamper.Chain
	// Throttle paces requests and trips on sustained blocking.
	Throttle *throttle.Throttle
	// OAST is the out-of-band client (nil when OOB is disabled).
	OAST *oast.Client
	// OASTVerified records whether the callback channel was proven to work
	// from this host, so that "no callback" can be read as a fact about the
	// target rather than about the network.
	OASTVerified bool
	// WAF is the fingerprint result for the target.
	WAF waf.Result
	// BlockedBody reports whether the last response looked like a block page.
	blockPatternHit atomic.Bool
}

// MarkBlocked records that a response matched a WAF block page.
func (rs *RunState) MarkBlocked(b bool) { rs.blockPatternHit.Store(b) }

// LastBlocked reports the most recent block-page verdict.
func (rs *RunState) LastBlocked() bool { return rs.blockPatternHit.Load() }

// TamperNames returns the active tamper chain for reporting.
func (rs *RunState) TamperNames() []string {
	rs.mu.RLock()
	defer rs.mu.RUnlock()
	return rs.Tamper.Names()
}

// SetTamper swaps the active tamper chain at runtime.
func (rs *RunState) SetTamper(c *tamper.Chain) {
	rs.mu.Lock()
	rs.Tamper = c
	rs.mu.Unlock()
}

// GetTamper returns the active tamper chain.
func (rs *RunState) GetTamper() *tamper.Chain {
	rs.mu.RLock()
	defer rs.mu.RUnlock()
	return rs.Tamper
}

func NewRunState() *RunState {
	rs := &RunState{
		Vectors:       make(map[string]string),
		BoolCheckOnCT: true,
		Cases:         []string{},
	}
	rs.ReqCounter.Store(1)
	return rs
}

func (rs *RunState) SetBackend(b string) {
	rs.mu.Lock()
	rs.Backend = b
	rs.mu.Unlock()
}

func (rs *RunState) GetBackend() string {
	rs.mu.RLock()
	defer rs.mu.RUnlock()
	return rs.Backend
}

func (rs *RunState) SetVector(key, val string) {
	rs.mu.Lock()
	rs.Vectors[key] = val
	rs.mu.Unlock()
}

func (rs *RunState) GetVector(key string) string {
	rs.mu.RLock()
	defer rs.mu.RUnlock()
	return rs.Vectors[key]
}

func (rs *RunState) SetBase(v interface{}) {
	rs.mu.Lock()
	rs.Base = v
	rs.mu.Unlock()
}

func (rs *RunState) GetBase() interface{} {
	rs.mu.RLock()
	defer rs.mu.RUnlock()
	return rs.Base
}

// SetBooleanRefs records the true/false reference pages produced by boolean
// detection so inference can classify later responses against both of them.
func (rs *RunState) SetBooleanRefs(attackTrue, attackFalse interface{}) {
	rs.mu.Lock()
	rs.Attack00 = attackTrue
	rs.Attack01 = attackFalse
	rs.mu.Unlock()
}

// GetBooleanRefs returns the true/false reference pages, either of which may
// be nil when detection did not produce one.
func (rs *RunState) GetBooleanRefs() (attackTrue, attackFalse interface{}) {
	rs.mu.RLock()
	defer rs.mu.RUnlock()
	return rs.Attack00, rs.Attack01
}

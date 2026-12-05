package api

import (
	"net/http"
	"path/filepath"
	"sync"
	"time"

	"github.com/SREsAreHumanToo/ARTEX-CC/tools"
	"github.com/SREsAreHumanToo/ARTEX-CC/traffic"
)

type API struct {
	seedReadLog   seedLog
	seedWriteLog  seedLog
	store         tools.Store
	traffic       *traffic.Traffic
	taskID        int64
	explorationID int64

	files     *FileStore
	workspace string
	claudeBin string
	hub       *Hub
	changes   changeBatcher
	unowned   unownedAlerts
	logs      *LogBuffer
	chat      *ChatStore
	runner    ChatRunner

	toolList  []ToolInfo
	gateTools map[string]bool

	captureExec tools.ExecConfig

	wrapupChanged   func()
	approvals       approvalWaiters
	approvalTimeout time.Duration

	authRequired bool
	allowedHosts []string
	cookieSecure *bool
	authMu       sync.Mutex
	setupToken   string
}

type Option func(*API)

func WithDataDir(dir string) Option {
	return func(a *API) {
		a.files = NewFileStore(dir)
		a.workspace = filepath.Join(dir, workspaceDir)
	}
}

func WithRunner(r ChatRunner) Option {
	return func(a *API) { a.runner = r }
}

// WithCaptureExec tells the runner hook how capture_command_output runs its
// commands, so it gates them where they run.
func WithCaptureExec(ec tools.ExecConfig) Option {
	return func(a *API) { a.captureExec = ec }
}

func WithAllowedHosts(hosts []string) Option {
	return func(a *API) { a.allowedHosts = hosts }
}

func WithCookieSecure(secure bool) Option {
	return func(a *API) { a.cookieSecure = &secure }
}

// WithWrapupChanged installs a callback run after the web UI changes the
// wrap-up state, so the MCP server in the same process drops its cache.
// WithApprovalTimeout sets how long a tool call an intercept rule asks
// about waits for the operator before it is denied.
func WithApprovalTimeout(d time.Duration) Option {
	return func(a *API) { a.approvalTimeout = d }
}

func WithWrapupChanged(fn func()) Option {
	return func(a *API) { a.wrapupChanged = fn }
}

func WithClaudeBin(path string) Option {
	return func(a *API) { a.claudeBin = path }
}

func New(store tools.Store, t *traffic.Traffic, taskID, explorationID int64, opts ...Option) *API {
	a := &API{
		store:         store,
		traffic:       t,
		taskID:        taskID,
		explorationID: explorationID,
		claudeBin:     "claude",
		hub:           NewHub(),
	}
	for _, opt := range opts {
		opt(a)
	}
	if a.files != nil {
		a.chat = NewChatStore(a.files)
		if a.runner != nil {
			a.runner.Bind(a.chat, a.hub)
			if r, ok := a.runner.(*Runner); ok {
				r.SetSettings(a.llmSettings)
				r.SetWrapup(a.store, a.explorationID, func(level string) {
					if a.wrapupChanged != nil {
						a.wrapupChanged()
					}
					a.Broadcast(eventWrapupChanged, map[string]any{"level": level})
				})
			}
		}
	}
	return a
}

func (a *API) Handler() http.Handler {
	mux := http.NewServeMux()
	a.registerEngagementRoutes(mux)
	a.registerFindingsRoutes(mux)
	a.registerAssetsRoutes(mux)
	a.registerTrafficRoutes(mux)
	a.registerActivityRoutes(mux)
	a.registerCoverageRoutes(mux)
	a.registerCredentialsRoutes(mux)
	a.registerConstraintsRoutes(mux)
	a.registerHintsRoutes(mux)
	a.registerWrapupRoutes(mux)
	a.registerScopeRoutes(mux)
	a.registerEventsRoutes(mux)
	a.registerLogsRoutes(mux)
	a.registerTasksRoutes(mux)
	if a.chat != nil {
		a.registerChatRoutes(mux)
		a.registerCommandsRoutes(mux)
		a.registerUsageRoutes(mux)
	}
	if a.files != nil {
		a.registerAgentsRoutes(mux)
		a.registerLLMSettingsRoutes(mux)
		a.registerInterceptRoutes(mux)
		a.registerMCPConfigRoutes(mux)
		a.registerSkillsRoutes(mux)
		a.registerWorkspaceRoutes(mux)
	}
	a.registerToolsRoutes(mux)
	a.registerAuthRoutes(mux)
	return sameOriginWrites(a.allowedHosts, a.authMiddleware(mux))
}

// Command api runs the SAST Link v2 HTTP API server.
package main

import (
	"context"
	"fmt"
	"log"
	"log/slog"
	"os"
	"os/signal"
	"runtime"
	"syscall"

	"github.com/gin-gonic/gin"
	"github.com/joho/godotenv"
	"github.com/prometheus/client_golang/prometheus/promhttp"
	_ "go.uber.org/automaxprocs" // calibrate GOMAXPROCS to the container's cgroup CPU quota

	"github.com/NJUPT-SAST/sast-link-backend-v2/internal/config"
	"github.com/NJUPT-SAST/sast-link-backend-v2/internal/db"
	"github.com/NJUPT-SAST/sast-link-backend-v2/internal/health"
	"github.com/NJUPT-SAST/sast-link-backend-v2/internal/metrics"
	internalredis "github.com/NJUPT-SAST/sast-link-backend-v2/internal/redis"
	"github.com/NJUPT-SAST/sast-link-backend-v2/internal/service/adminclient"
	"github.com/NJUPT-SAST/sast-link-backend-v2/internal/web"
	"github.com/NJUPT-SAST/sast-link-backend-v2/internal/web/adminhandler"
	"github.com/NJUPT-SAST/sast-link-backend-v2/internal/web/alumnihandler"
	"github.com/NJUPT-SAST/sast-link-backend-v2/internal/web/badgehandler"
	"github.com/NJUPT-SAST/sast-link-backend-v2/internal/web/clientrequesthandler"
	"github.com/NJUPT-SAST/sast-link-backend-v2/internal/web/departmenthandler"
	"github.com/NJUPT-SAST/sast-link-backend-v2/internal/web/notificationshandler"
	"github.com/NJUPT-SAST/sast-link-backend-v2/internal/web/oauthhandler"
	"github.com/NJUPT-SAST/sast-link-backend-v2/internal/web/oauthloginhandler"
	"github.com/NJUPT-SAST/sast-link-backend-v2/internal/web/sessionhandler"
)

func main() {
	if err := run(); err != nil {
		log.Fatal(err)
	}
}

func run() error {
	if os.Getenv("APP_ENV") != "production" {
		_ = godotenv.Load()
	}

	cfg, err := config.Load()
	if err != nil {
		return fmt.Errorf("load config: %w", err)
	}
	if validateErr := cfg.ValidateAPIAuth(); validateErr != nil {
		return fmt.Errorf("validate API auth config: %w", validateErr)
	}

	setupLogger(cfg.LogLevel)
	// Posture warnings after the logger is up: see WarnProductionLinkSecurity.
	cfg.WarnProductionLinkSecurity()
	cfg.WarnRetentionTicketAge()
	// automaxprocs calibrates GOMAXPROCS from the container's cgroup CPU quota; log the effective value.
	slog.Info("effective GOMAXPROCS", slog.Int("gomaxprocs", runtime.GOMAXPROCS(0)))

	database, err := db.Open(cfg.PostgresDSN())
	if err != nil {
		return fmt.Errorf("open database: %w", err)
	}
	defer func() { _ = db.Close(database) }()

	rdb, err := internalredis.New(cfg.RedisAddr(), cfg.RedisSecret, cfg.RedisDB)
	if err != nil {
		return fmt.Errorf("open redis: %w", err)
	}
	defer func() { _ = internalredis.Close(rdb) }()

	// Pool-state sources for /metrics: both are atomic in-memory reads on
	// scrape, never a store round trip.
	if sqlDB, sqlErr := database.DB(); sqlErr == nil {
		metrics.SetDBPoolSource(func() metrics.DBPoolSnapshot {
			return metrics.SnapshotDBPool(sqlDB.Stats())
		})
	} else {
		slog.Warn("expose db pool stats unavailable", "error", sqlErr)
	}
	metrics.SetRedisPoolSource(func() metrics.RedisPoolSnapshot {
		s := rdb.PoolStats()
		return metrics.RedisPoolSnapshot{
			Hits:       uint64(s.Hits),
			Misses:     uint64(s.Misses),
			Timeouts:   uint64(s.Timeouts),
			TotalConns: uint64(s.TotalConns),
			IdleConns:  uint64(s.IdleConns),
		}
	})

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	runtime, err := buildSessionRuntime(ctx, cfg, database, rdb)
	if err != nil {
		return err
	}

	// Release mode suppresses gin's debug-mode per-request overhead and startup noise.
	if cfg.AppEnv != "development" {
		gin.SetMode(gin.ReleaseMode)
	}
	router, err := web.NewRouter(cfg.CORSAllowedOrigins, cfg.TrustedProxies, cfg.HSTSMaxAge)
	if err != nil {
		return fmt.Errorf("create router: %w", err)
	}
	// Application metrics: the middleware is registered in web.NewRouter as the
	// outermost middleware (outside gin.Recovery, so a recovered panic still
	// counts), and the scrape endpoint below exposes the default Prometheus
	// registry. Like /health it is an anonymous scrape surface, deliberately
	// outside every auth gate.
	router.GET("/metrics", gin.WrapH(promhttp.Handler()))
	// pprof is fail-closed: PPROF_ENABLED is the only switch. APP_ENV no longer
	// turns it on implicitly, because the failure mode of that default is a missing
	// variable exposing an unauthenticated debug surface on a production host —
	// /debug/pprof drives CPU sampling and dumps goroutine/heap state, and a
	// deployment that forgot APP_ENV=production would never know it was on.
	if cfg.EnablePprof {
		registerProfiling(router)
	}
	health.New(map[string]func() error{
		"db":    func() error { return pingDB(database) },
		"redis": func() error { return pingRedis(rdb) },
	}).Register(router)
	// The department catalogue is as public as /health: an integrator needs the
	// key→label list before any sign-in, and the seven names are organizational
	// facts rather than personal data.
	departmenthandler.RegisterRoutes(router)
	// The /user group authenticates through RequireUserAuth so a registered client
	// can act on a user's own behalf within the scopes its token holds.
	sessionhandler.RegisterRoutes(router, runtime.Handler, sessionhandler.Gates{
		RequireAuth:       runtime.Auth.RequireUserAuth(),
		RequireReadScope:  runtime.Auth.RequireDelegatedScope(sessionhandler.ReadScopes...),
		RequireWriteScope: runtime.Auth.RequireDelegatedScope(sessionhandler.WriteScopes...),
		// Logout admits an expired access token so a stale tab can still end its session.
		RequireLogoutAuth: runtime.Auth.RequireUserLogoutAuth(),
	})
	oauthhandler.RegisterRoutes(router, runtime.OAuth, runtime.Auth.RequireAuth())
	oauthloginhandler.RegisterRoutes(router, runtime.OAuthLogin, oauthloginhandler.Gates{
		RequireAuth:       runtime.Auth.RequireAuth(),
		RequireWriteScope: runtime.Auth.RequireDelegatedScope(oauthloginhandler.WriteScopes...),
	})
	// The admin group authenticates through RequireAdminAuth, the only surface an
	// admin-scoped token may reach within the scopes it holds.
	adminhandler.RegisterRoutes(router, runtime.Admin, adminhandler.Gates{
		RequireAuth:       runtime.Auth.RequireAdminAuth(),
		RequireReadScope:  runtime.Auth.RequireDelegatedScope(adminhandler.ReadScopes...),
		RequireWriteScope: runtime.Auth.RequireDelegatedScope(adminhandler.WriteScopes...),
		RequireAdmin:      runtime.Auth.RequireRole(adminhandler.AdminRole),
		RequireReader:     runtime.Auth.RequireRole(adminhandler.ReaderRoles...),
		RequireUserWriter: runtime.Auth.RequireRole(adminhandler.UserWriterRoles...),
	})
	// The owner surface is the self-service side of the registry: an owner manages
	// the registrations owner_user_id names. It authenticates through the user gate,
	// is bounded by the user scopes, and admits exactly the roles that may own a
	// client — the same set the service enforces on every owner write.
	adminhandler.RegisterOwnerRoutes(router, runtime.Admin, adminhandler.OwnerGates{
		RequireAuth:       runtime.Auth.RequireUserAuth(),
		RequireReadScope:  runtime.Auth.RequireDelegatedScope(sessionhandler.ReadScopes...),
		RequireWriteScope: runtime.Auth.RequireDelegatedScope(sessionhandler.WriteScopes...),
		RequireOwner:      runtime.Auth.RequireRole(adminclient.OwnerRoles...),
	})
	// The account-request routes mount their own /admin group behind the same gates.
	// POST /alumni-requests stays outside it: applicants have no account, so the
	// Turnstile check and rate limiter protect it rather than a middleware.
	alumnihandler.RegisterRoutes(router, runtime.Alumni, alumnihandler.Gates{
		RequireAuth:       runtime.Auth.RequireAdminAuth(),
		RequireReadScope:  runtime.Auth.RequireDelegatedScope(alumnihandler.ReadScopes...),
		RequireWriteScope: runtime.Auth.RequireDelegatedScope(alumnihandler.WriteScopes...),
		RequireAdmin:      runtime.Auth.RequireRole(alumnihandler.AdminRole),
	})
	// The registration-request flow: the applicant's surface shares the owner
	// surface's gates (whoever may hold a client may ask for one), and the
	// reviewer's queue is admin-only like the alumni queue.
	clientrequesthandler.RegisterUserRoutes(router, runtime.ClientRequests, clientrequesthandler.UserGates{
		RequireAuth:       runtime.Auth.RequireUserAuth(),
		RequireReadScope:  runtime.Auth.RequireDelegatedScope(sessionhandler.ReadScopes...),
		RequireWriteScope: runtime.Auth.RequireDelegatedScope(sessionhandler.WriteScopes...),
		RequireApplicant:  runtime.Auth.RequireRole(adminclient.OwnerRoles...),
	})
	clientrequesthandler.RegisterAdminRoutes(router, runtime.ClientRequests, clientrequesthandler.AdminGates{
		RequireAuth:       runtime.Auth.RequireAdminAuth(),
		RequireReadScope:  runtime.Auth.RequireDelegatedScope(adminhandler.ReadScopes...),
		RequireWriteScope: runtime.Auth.RequireDelegatedScope(adminhandler.WriteScopes...),
		RequireAdmin:      runtime.Auth.RequireRole(adminhandler.AdminRole),
	})
	badgehandler.RegisterRoutes(router, runtime.Badge, badgehandler.Gates{
		RequireAuth:       runtime.Auth.RequireUserAuth(),
		RequireReadScope:  runtime.Auth.RequireDelegatedScope(badgehandler.ReadScopes...),
		RequireWriteScope: runtime.Auth.RequireDelegatedScope(badgehandler.WriteScopes...),
	})
	// The new-ticket notice preference sits on the user surface — it is the
	// subject's own setting — behind the admin role gate, because the queue the
	// notice is about admits administrators only.
	notificationshandler.RegisterRoutes(router, runtime.NotificationSettings, notificationshandler.Gates{
		RequireAuth:       runtime.Auth.RequireUserAuth(),
		RequireReadScope:  runtime.Auth.RequireDelegatedScope(notificationshandler.ReadScopes...),
		RequireWriteScope: runtime.Auth.RequireDelegatedScope(notificationshandler.WriteScopes...),
		RequireAdmin:      runtime.Auth.RequireRole(adminhandler.AdminRole),
	})

	slog.Info("server starting", slog.String("port", cfg.AppPort))
	return serve(ctx, ":"+cfg.AppPort, router, runtime.Workers)
}

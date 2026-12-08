package rpc

import (
	"context"
	"crypto/fips140"
	"encoding/json"
	"errors"

	"github.com/gofastercloud/qaudit/pkg/engine"
	"github.com/gofastercloud/qaudit/pkg/model"
	"github.com/gofastercloud/qaudit/pkg/transport"
	"google.golang.org/grpc"
	"google.golang.org/grpc/encoding"
)

type jsonCodec struct{}

func (jsonCodec) Marshal(v any) ([]byte, error)   { return json.Marshal(v) }
func (jsonCodec) Unmarshal(b []byte, v any) error { return json.Unmarshal(b, v) }
func (jsonCodec) Name() string                    { return "json" }

func init() {
	encoding.RegisterCodec(jsonCodec{})
}

// HealthRequest mirrors proto/qaudit.proto HealthRequest.
type HealthRequest struct{}

// HealthResponse mirrors proto/qaudit.proto HealthResponse.
type HealthResponse struct {
	Status       string `json:"status"`
	Version      string `json:"version"`
	FIPSEnforced bool   `json:"fips_enforced"`
}

// ScanRequest mirrors proto/qaudit.proto ScanRequest.
type ScanRequest struct {
	Targets    []string `json:"targets"`
	Ports      []uint16 `json:"ports,omitempty"`
	Policies   []string `json:"policies,omitempty"`
	Offline    bool     `json:"offline,omitempty"`
	Gentle     bool     `json:"gentle,omitempty"`
	ProxyProto string   `json:"proxy_proto,omitempty"`
}

// ScanResponse mirrors proto/qaudit.proto ScanResponse.
type ScanResponse struct {
	Results       []model.ScanResult `json:"results"`
	TotalFindings int                `json:"total_findings"`
}

// QAuditServiceServer implements qaudit.v1.QAuditService over gRPC.
type QAuditServiceServer interface {
	Health(context.Context, *HealthRequest) (*HealthResponse, error)
	Scan(context.Context, *ScanRequest) (*ScanResponse, error)
}

func (h *Handler) Health(_ context.Context, _ *HealthRequest) (*HealthResponse, error) {
	ver := h.Version
	if ver == "" {
		ver = "2026.12.0-dev"
	}
	return &HealthResponse{
		Status:       "ok",
		Version:      ver,
		FIPSEnforced: fips140.Enforced(),
	}, nil
}

func (h *Handler) Scan(ctx context.Context, req *ScanRequest) (*ScanResponse, error) {
	if len(req.Targets) == 0 {
		return nil, errors.New("targets required")
	}
	ports := req.Ports
	if len(ports) == 0 {
		ports = []uint16{443}
	}
	targets, err := engine.ExpandTargets(ctx, req.Targets, ports, nil)
	if err != nil {
		return nil, err
	}
	for i := range targets {
		if req.ProxyProto != "" {
			targets[i].ProxyProto = req.ProxyProto
		}
	}
	var out ScanResponse
	for res := range h.Scanner.ScanAll(ctx, targets) {
		out.TotalFindings += len(res.Findings)
		out.Results = append(out.Results, res)
	}
	return &out, nil
}

// NewGRPCServer constructs a grpc.Server with qaudit.v1.QAuditService registered (JSON codec).
func NewGRPCServer(h *Handler, opts ...grpc.ServerOption) *grpc.Server {
	gs := grpc.NewServer(opts...)
	gs.RegisterService(&grpc.ServiceDesc{
		ServiceName: "qaudit.v1.QAuditService",
		HandlerType: (*QAuditServiceServer)(nil),
		Methods: []grpc.MethodDesc{
			{
				MethodName: "Health",
				Handler: func(srv any, ctx context.Context, dec func(any) error, interceptor grpc.UnaryServerInterceptor) (any, error) {
					in := new(HealthRequest)
					if err := dec(in); err != nil {
						return nil, err
					}
					if interceptor == nil {
						return srv.(QAuditServiceServer).Health(ctx, in)
					}
					info := &grpc.UnaryServerInfo{Server: srv, FullMethod: "/qaudit.v1.QAuditService/Health"}
					return interceptor(ctx, in, info, func(ctx context.Context, req any) (any, error) {
						return srv.(QAuditServiceServer).Health(ctx, req.(*HealthRequest))
					})
				},
			},
			{
				MethodName: "Scan",
				Handler: func(srv any, ctx context.Context, dec func(any) error, interceptor grpc.UnaryServerInterceptor) (any, error) {
					in := new(ScanRequest)
					if err := dec(in); err != nil {
						return nil, err
					}
					if interceptor == nil {
						return srv.(QAuditServiceServer).Scan(ctx, in)
					}
					info := &grpc.UnaryServerInfo{Server: srv, FullMethod: "/qaudit.v1.QAuditService/Scan"}
					return interceptor(ctx, in, info, func(ctx context.Context, req any) (any, error) {
						return srv.(QAuditServiceServer).Scan(ctx, req.(*ScanRequest))
					})
				},
			},
		},
	}, h)
	return gs
}

// ServeGRPC binds a hardened non-MPTCP TCP listener and serves gRPC until ctx cancels.
func ServeGRPC(ctx context.Context, addr string, h *Handler) error {
	lc := transport.NewHardenedListenConfig()
	ln, err := lc.Listen(ctx, "tcp", addr)
	if err != nil {
		return err
	}
	gs := NewGRPCServer(h)
	go func() {
		<-ctx.Done()
		gs.GracefulStop()
	}()
	return gs.Serve(ln)
}

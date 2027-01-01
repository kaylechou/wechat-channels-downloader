package update

// Updater is the safe-update domain interface (second review, §2.2):
// manifest fetch -> Ed25519 verification (fail-closed, incl. freshness)
// -> verified download -> allowlist extraction -> smoke -> atomic swap
// is one pipeline whose stages cannot be skipped or reordered by
// callers. Orchestration gets only the fully verified result.

import (
	"context"
	"fmt"
)

// ManifestSource fetches raw manifest bytes from the authoritative
// source. Transport only: trust comes from ParseManifest's signature
// and freshness checks, never from where the bytes came from.
type ManifestSource func(ctx context.Context) ([]byte, error)

// Updater is the component-update contract.
type Updater interface {
	// FetchManifest fetches and fully verifies a manifest (schema,
	// asset pinning, freshness, Ed25519 signature / fail-closed).
	FetchManifest(ctx context.Context, src ManifestSource) (*Manifest, error)
	// Install installs one asset from an already-verified manifest.
	Install(ctx context.Context, comp *Component, asset *ComponentAsset, installRoot string) (*InstallResult, error)
	// Rollback restores the previous install of a component.
	Rollback(installRoot, id string) error
	// Update runs the whole pipeline for one component: fetch+verify
	// the manifest, select the platform asset from it, install it.
	// There is no path from unverified bytes to Install.
	Update(ctx context.Context, src ManifestSource, componentID, platform, arch, installRoot string) (*InstallResult, error)
}

// Pipeline is the production Updater. InstallFn is injectable for
// tests (stage-order assertions); nil means InstallComponent.
type Pipeline struct {
	InstallFn func(ctx context.Context, comp *Component, asset *ComponentAsset, installRoot string) (*InstallResult, error)
}

var _ Updater = Pipeline{}

func (p Pipeline) FetchManifest(ctx context.Context, src ManifestSource) (*Manifest, error) {
	if src == nil {
		return nil, fmt.Errorf("组件清单来源为空")
	}
	data, err := src(ctx)
	if err != nil {
		return nil, fmt.Errorf("拉取组件清单失败: %w", err)
	}
	return ParseManifest(data)
}

func (p Pipeline) Install(ctx context.Context, comp *Component, asset *ComponentAsset, installRoot string) (*InstallResult, error) {
	if p.InstallFn != nil {
		return p.InstallFn(ctx, comp, asset, installRoot)
	}
	return InstallComponent(ctx, comp, asset, installRoot)
}

func (p Pipeline) Rollback(installRoot, id string) error {
	return RollbackComponent(installRoot, id)
}

func (p Pipeline) Update(ctx context.Context, src ManifestSource, componentID, platform, arch, installRoot string) (*InstallResult, error) {
	manifest, err := p.FetchManifest(ctx, src)
	if err != nil {
		return nil, err
	}
	comp := manifest.Find(componentID)
	if comp == nil {
		return nil, fmt.Errorf("组件清单中没有组件 %q", componentID)
	}
	if comp.BundledWithApp {
		return nil, fmt.Errorf("组件 %s 随应用打包，不单独更新", componentID)
	}
	asset := comp.AssetFor(platform, arch)
	if asset == nil {
		return nil, fmt.Errorf("组件 %s 没有 %s/%s 资产", componentID, platform, arch)
	}
	return p.Install(ctx, comp, asset, installRoot)
}

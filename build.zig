const std = @import("std");

pub fn build(b: *std.Build) void {
    const target = b.standardTargetOptions(.{});
    const optimize = b.standardOptimizeOption(.{ .preferred_optimize_mode = .ReleaseSafe });

    const opts = .{ .target = target, .optimize = optimize };

    // Core modules
    const crypto_mod = b.addModule("crypto", .{ .root_source_file = b.path("src/crypto/mod.zig") });
    const net_mod = b.addModule("net", .{ .root_source_file = b.path("src/net/mod.zig") });
    const storage_mod = b.addModule("storage", .{ .root_source_file = b.path("src/storage/mod.zig") });
    const protocol_mod = b.addModule("protocol", .{ .root_source_file = b.path("src/protocol/mod.zig") });
    const mesh_mod = b.addModule("mesh", .{ .root_source_file = b.path("src/mesh/mod.zig") });
    const mcp_mod = b.addModule("mcp", .{ .root_source_file = b.path("src/mcp/mod.zig") });

    // Hub executable
    const hub_exe = b.addExecutable(.{
        .name = "mesh-hub",
        .root_source_file = b.path("src/hub/main.zig"),
        .target = target,
        .optimize = optimize,
    });
    hub_exe.root_module.addImport("crypto", crypto_mod);
    hub_exe.root_module.addImport("net", net_mod);
    hub_exe.root_module.addImport("storage", storage_mod);
    hub_exe.root_module.addImport("protocol", protocol_mod);
    hub_exe.root_module.addImport("mesh", mesh_mod);
    hub_exe.root_module.addImport("mcp", mcp_mod);
    hub_exe.linkLibC();
    hub_exe.linkSystemLibrary("ssl");
    hub_exe.linkSystemLibrary("crypto");
    b.installArtifact(hub_exe);

    // Node executable
    const node_exe = b.addExecutable(.{
        .name = "mesh-node",
        .root_source_file = b.path("src/node/main.zig"),
        .target = target,
        .optimize = optimize,
    });
    node_exe.root_module.addImport("crypto", crypto_mod);
    node_exe.root_module.addImport("net", net_mod);
    node_exe.root_module.addImport("storage", storage_mod);
    node_exe.root_module.addImport("protocol", protocol_mod);
    node_exe.root_module.addImport("mesh", mesh_mod);
    node_exe.root_module.addImport("mcp", mcp_mod);
    node_exe.linkLibC();
    node_exe.linkSystemLibrary("ssl");
    node_exe.linkSystemLibrary("crypto");
    b.installArtifact(node_exe);

    // CLI client executable
    const client_exe = b.addExecutable(.{
        .name = "mcp-client",
        .root_source_file = b.path("src/client/main.zig"),
        .target = target,
        .optimize = optimize,
    });
    client_exe.root_module.addImport("crypto", crypto_mod);
    client_exe.root_module.addImport("net", net_mod);
    client_exe.root_module.addImport("protocol", protocol_mod);
    client_exe.root_module.addImport("mcp", mcp_mod);
    client_exe.linkLibC();
    b.installArtifact(client_exe);

    // Tests
    const unit_tests = b.addTest(.{
        .root_source_file = b.path("src/tests.zig"),
        .target = target,
        .optimize = optimize,
    });
    unit_tests.root_module.addImport("crypto", crypto_mod);
    unit_tests.root_module.addImport("net", net_mod);
    unit_tests.root_module.addImport("storage", storage_mod);
    unit_tests.root_module.addImport("protocol", protocol_mod);
    unit_tests.root_module.addImport("mesh", mesh_mod);
    unit_tests.root_module.addImport("mcp", mcp_mod);
    const run_unit_tests = b.addRunArtifact(unit_tests);
    const test_step = b.step("test", "Run unit tests");
    test_step.dependOn(&run_unit_tests.step);

    // Run steps
    const run_hub = b.addRunArtifact(hub_exe);
    const run_hub_step = b.step("run-hub", "Run the mesh-hub");
    run_hub_step.dependOn(&run_hub.step);

    const run_node = b.addRunArtifact(node_exe);
    const run_node_step = b.step("run-node", "Run the mesh-node");
    run_node_step.dependOn(&run_node.step);
}

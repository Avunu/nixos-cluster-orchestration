# lib/ssh.nix — what the nodes' sshd, stage 2's and the initrd's, accept.
{
  # Hybrid post-quantum key exchange only: a session recorded today is not readable by
  # whoever breaks X25519 later. ML-KEM-768 first (OpenSSH 9.9 and later), then
  # Streamlined NTRU Prime under both its names (9.9's, and 8.5's @openssh.com one), for
  # a client between those. A client that offers only curve25519 or ECDH is refused at
  # the key exchange. modules/cluster-common.nix sets it for stage 2, and the initrd's
  # sshd takes the same setting (nixpkgs' initrd-ssh.nix reads services.openssh.settings),
  # which modules/boot-security.nix asserts.
  kexAlgorithms = [
    "mlkem768x25519-sha256"
    "sntrup761x25519-sha512"
    "sntrup761x25519-sha512@openssh.com"
  ];

  # The initrd's hybrid host key: ML-DSA-44 and Ed25519 together, a signature a forger
  # has to break both of. The IANA name, which OpenSSH 10.6 uses.
  hybridHostKeyType = "ssh-mldsa44-ed25519";
}

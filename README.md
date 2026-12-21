# Audit CrossChainRelay
M. Reza D. Nur (26.51.1011) - Blockchain dan FinTech Security

## Instalasi (perlu Foundry: https://getfoundry.sh)
    git init   # jika belum berupa repositori git
    forge install foundry-rs/forge-std
    forge install OpenZeppelin/openzeppelin-contracts@v5.1.0

## Pengujian
    forge test -vv

`test_Vuln_*` LULUS berarti kelemahan terbukti pada VulnerableContract.
`test_Fixed_*` LULUS berarti serangan ditolak / fungsi normal berjalan.

## Catatan
- VulnerableContract.sol: isi sesuai soal, hanya ditambah dua kurung kurawal penutup dan indentasi.
- Kontrak asli tidak punya receive(); saldo uji diisi dengan vm.deal.
- FixedContract memakai tanda tangan EIP-712; signer off-chain harus disesuaikan.


## Repositori
https://github.com/mreza-tech/audit-crosschain-relay
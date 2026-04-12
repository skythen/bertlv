{
  lib,
  buildGoModule,
}:
buildGoModule {
  pname = "bertlv";
  version = "0.2.0";

  src = lib.cleanSource ./..;

  vendorHash = null;

  doCheck = true;

  meta = with lib; {
    description = "Go BER-TLV encoding and decoding library";
    homepage = "https://github.com/skythen/bertlv";
    license = licenses.mit;
  };
}
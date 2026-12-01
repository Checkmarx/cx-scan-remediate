source = ["./dist/darwin_darwin_all/cxscanremediate"]
bundle_id = "com.checkmarx.cxscanremediate"

apple_id {
  username = "${AC_USER}"
  provider = "Z68SAQG5BR"
}

sign {
  application_identity = "Developer ID Application: CHECKMARX LTD (Z68SAQG5BR)"
}

# Notarization needs a zip; this zip is never released
zip {
  output_path = "./dist/cxscanremediate_darwin_notarize.zip"
}

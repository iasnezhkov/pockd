// SPDX-FileCopyrightText: 2026 pockd Contributors
// SPDX-License-Identifier: Apache-2.0
package dev.nonbiri.pockd

object HandoffVectors {
    const val CREATED: Long = 1796947200L
    const val BUNDLE_EXPIRES_AT: Long = 1796947260L
    const val BUNDLE_TAR_LENGTH: Int = 10240

    const val PAIR_KEY_HEX: String =
        "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"

    const val KID_HEX: String =
        "9eef609e7ae9248c"

    const val PATH_TOKEN: String =
        "67f9c12fcb9f7907"

    const val BUNDLE_KEY_HEX: String =
        "202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f"

    const val BUNDLE_NONCE_HEX: String =
        "404142434445464748494a4b"

    const val BUNDLE_TAR_SHA256: String =
        "a4394b9a56125ffbb77bba89d7e7b14164aad96d070185d75aacb79fc02898f2"

    const val BUNDLE_FRAME_SHA256: String =
        "db824cc001241c5f3e8c06644d34e0f4466b7797e7a688621c15197ce47eeeb9"

    const val BRIEF_JSON: String =
        "{\"agent\":\"claude\",\"branch\":\"release/0.3.0\",\"commit\":\"aaaaaaaaaa" +
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\",\"created\":1796947200,\"cwd_hint\":\"poc" +
            "kd\",\"done\":[\"wrote the codec\"],\"next\":[\"wire the ui\"],\"prompt\":" +
            "\"Finish track 2.\\nKeep the tests green.\",\"repo\":\"pockd\",\"t\":\"bri" +
            "ef\",\"title\":\"QR handoff\",\"url\":\"https://example.invalid/pockd.git" +
            "\",\"v\":1}"

    const val BRIEF_QR: String =
        "PKD1:Z6AW5074KT9CAOF-R4SSO8.5/EKN1A4EJB89/GE8D8F+HOB8IUOAQ1ECWS*S:+IBHG53R" +
            "AFO6K2C900S5ERDD+K9-SUVR%\$OZ.40:23IVJ-FBLR:4VRFJRC9IP4J1QX48 Y31U4ZL5AU83" +
            "Y0OFKP0V+V0IATST6\$NVB+MV.G7475FUJ7HUXO1/FXN1U:BH5L2PB.NPG-TVCQFN0ZDS6QPQE" +
            "K:P8W*T6OTAUK8TJLLAV2CBT1J03PQE6N5VF8VRH2SOQ3K:.9F7LSCKN.8NG4SLJX89F-CSL9-" +
            "M2K/CZQ3 KD7BIQ\$UT:SSGFYTBRZ6GME*FP9YIE+T4-R6TBNVEC-2LUGB7N\$MFN02TGTAFU0" +
            "5W"

    const val BRIEF_QR_UNSIGNED: String =
        "PKD1:Z6AV50F+HOB8IUOAQ1ECWS*S:+IBHG53RAFO6K2C900S5ERDD+K9-SUVR%\$OZ.40:23I" +
            "VJ-FBLR:4VRFJRC9IP4J1QX48 Y31U4ZL5AU83Y0OFKP0V+V0IATST6\$NVB+MV.G7475FUJ7H" +
            "UXO1/FXN1U:BH5L2PB.NPG-TVCQFN0ZDS6QPQEK:P8W*T6OTAUK8TJLLAV2CBT1J03PQE6N5VF" +
            "8VRH2SOQ3K:.9F7LSCKN.8NG4SLJX89F-CSL9-M2K/CZQ3 KD7BIQ\$UT:SSGFYTBRZ6GME*FP" +
            "9YIE+T4-R6TBNVEC-2LUGB7N\$MFN02TGTAFU05W"

    const val BRIEF_TEXT: String =
        "PKD1B:UEsBAZ7vYJ566SSMwuAu96DVT16YxUikcblBmY2QQU_DMAyF_0rkc5WWgZjWH8CFE1wB" +
            "oSx5a6KlSeS62yTEfycpF474ZH3v2U_2F5kJSWgkG83qQB0d2STrK2FEmAX9oO_1UAWb5zk0q_" +
            "lntRmGETga7_aHx8PDfjcMFV7dpw9basn27KrP5QQa3-jKWaDEQ9nsYOmjo4SbbFLgX2UNDRfO" +
            "c2krnkIKi1fCxp7VTr-nZ6BsRsEii5oYSLpmMEr-E9lmjxxwan2QWPPp5VV5k1w-NbhyrMiLlG" +
            "Xse9zMXCJ0SBcTg-u3NXqqD-noUu_7_gE"

    const val POINTER: String =
        "pockd-handoff://v1/bundle?r=get&ip=192.168.1.42&port=49173&k=2021222324252" +
            "62728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f&n=40414243444546474849" +
            "4a4b&h=db824cc001241c5f3e8c06644d34e0f4466b7797e7a688621c15197ce47eeeb9&s=" +
            "365&x=1796947260&kid=9eef609e7ae9248c&m=8d93f38c4967ef48a47f9d8d838a7ce6"

    const val BUNDLE_FRAME_HEX: String =
        "504b444201404142434445464748494a4b2f82f0ced346dd0c22fc2c22d7c5ed0710af7ee8" +
            "8d74b9d443fd932d498f5433b4644452023664ad7e0ec25b3875ce258dda7772109101db5d" +
            "13b77193af1ec6a39ec7a1d8e9b3fcd042375dd187b2dc882115a26e27266c35226a3a19a8" +
            "c41442b9a367c1c34ffdb14b27e7ee847aabb198487133d2cf3dce013ba680d8b444529d44" +
            "1fd1848ed27b01255346d075b2a918da6c1997bd8c792bd7f8fe1bdb6e88be9a703b9ba692" +
            "bf55fe8938d089efefd4cf0b593434311af9d3080659c0505fe0a416a067f77689efa0a822" +
            "3b502281dced4ee0fabf210f64a147946be0d70087e3e79f2d769a244863503522091f6626" +
            "3ff73a123ffaf878c19125aa361b0c8c90e7acbbfc917c6ebc478f45066f460f5ff88b802c" +
            "c640f177496ddf40a35deb31d1a39fff322e39d5f46550906b760befec8d5e73e8fd8b5341" +
            "9db7f40c7272142b1d1a8628dcd5925c7227ca0a1c3934d3075183688be1ac92"

}

#include <amr/consent.hpp>
#include <amr/crypto.hpp>

#include <cstdio>
#include <cstdlib>
#include <fstream>
#include <iostream>
#include <string>

static int g_passed = 0, g_failed = 0;
#define CHECK(cond) do { \
    if (cond) { g_passed++; } \
    else { g_failed++; \
        std::cerr << "FAIL: " << #cond \
                  << " at " << __FILE__ << ":" << __LINE__ << "\n"; } \
} while (0)

static std::string tmpdir() {
    const char* t = std::getenv("TMPDIR");
    return (t && t[0]) ? std::string(t) : std::string(".");
}

int main() {
    std::string root = tmpdir() + "/amr_consent_test_" + std::to_string(::getpid());
    amr::ConsentManager cm(root);

    // 1) UUID format + uniqueness
    {
        std::string u1 = amr::ConsentManager::generate_uuid_v4();
        std::string u2 = amr::ConsentManager::generate_uuid_v4();
        CHECK(u1.length() == 36);
        CHECK(u1 != u2);
        CHECK(u1[8] == '-');
        CHECK(u1[13] == '-');
        CHECK(u1[18] == '-');
        CHECK(u1[23] == '-');
        CHECK(u1[14] == '4');  // v4
        char c = u1[19];
        CHECK(c == '8' || c == '9' || c == 'a' || c == 'b');
    }

    // 2) ISO 8601
    {
        std::string now = amr::ConsentManager::iso8601_now();
        CHECK(now.length() == 20);
        CHECK(now[4] == '-');
        CHECK(now[10] == 'T');
        CHECK(now[19] == 'Z');
        std::string later = amr::ConsentManager::iso8601_add_hours(24);
        CHECK(later > now);
    }

    // 3) Create consent
    std::string cid;
    {
        amr::ConsentRecord r;
        r.customer_id = "CUST_TEST_001";
        r.target_serial = "R9KX5033WBB";
        r.operation = "backup";
        r.scope = {"sdcard/DCIM", "sdcard/Download"};
        r.expires_at = amr::ConsentManager::iso8601_add_hours(24);
        r.operator_name = "workshop_tech";
        r.witness = "witness_001";
        r.verbal_or_written = "written";
        cid = cm.create_consent(r);
        CHECK(!cid.empty());
        CHECK(cid.length() == 36);
    }

    // 4) Load back + verify fields
    {
        amr::ConsentRecord r;
        CHECK(cm.load_consent(cid, r));
        CHECK(r.consent_id == cid);
        CHECK(r.customer_id == "CUST_TEST_001");
        CHECK(r.target_serial == "R9KX5033WBB");
        CHECK(r.operation == "backup");
        CHECK(r.scope.size() == 2);
        CHECK(r.scope[0] == "sdcard/DCIM");
        CHECK(r.scope[1] == "sdcard/Download");
        CHECK(r.operator_name == "workshop_tech");
        CHECK(r.witness == "witness_001");
        CHECK(r.verbal_or_written == "written");
        CHECK(!r.revoked);
        CHECK(!r.created_at.empty());
        CHECK(!r.expires_at.empty());
    }

    // 5) is_valid
    CHECK(cm.is_valid(cid));

    // 6) list_consents
    {
        auto list = cm.list_consents();
        CHECK(list.size() == 1);
        CHECK(list[0].consent_id == cid);
    }

    // 7) Revoke
    CHECK(cm.revoke_consent(cid, "customer_cancelled"));
    CHECK(!cm.is_valid(cid));
    {
        amr::ConsentRecord r;
        CHECK(cm.load_consent(cid, r));
        CHECK(r.revoked);
        CHECK(!r.revoked_at.empty());
        CHECK(r.revoked_reason == "customer_cancelled");
    }
    // revoke is idempotent
    CHECK(cm.revoke_consent(cid, "customer_cancelled"));

    // 8) Reject missing required fields
    {
        amr::ConsentRecord r;
        r.customer_id = "C1";
        r.target_serial = "S1";
        r.operation = "backup";
        r.scope = {"x"};
        r.expires_at = amr::ConsentManager::iso8601_add_hours(1);
        r.customer_id = "";
        CHECK(cm.create_consent(r).empty());
    }
    {
        amr::ConsentRecord r;
        r.customer_id = "C1";
        r.target_serial = "S1";
        r.operation = "backup";
        r.expires_at = amr::ConsentManager::iso8601_add_hours(1);
        // scope empty
        CHECK(cm.create_consent(r).empty());
    }
    {
        amr::ConsentRecord r;
        r.customer_id = "C1";
        r.target_serial = "S1";
        r.operation = "backup";
        r.scope = {"x"};
        // expires_at empty
        CHECK(cm.create_consent(r).empty());
    }

    // 9) Reject forbidden chars
    {
        amr::ConsentRecord r;
        r.customer_id = "C1\ninject";
        r.target_serial = "S1";
        r.operation = "backup";
        r.scope = {"x"};
        r.expires_at = amr::ConsentManager::iso8601_add_hours(1);
        CHECK(cm.create_consent(r).empty());
    }

    // 10) Reject expires <= created
    {
        amr::ConsentRecord r;
        r.customer_id = "C1";
        r.target_serial = "S1";
        r.operation = "backup";
        r.scope = {"x"};
        r.expires_at = "1970-01-01T00:00:00Z";
        CHECK(cm.create_consent(r).empty());
    }

    // 11) Consent file contents are readable
    {
        std::string path = cm.consent_path(cid);
        std::ifstream f(path);
        CHECK(f.good());
        std::string line;
        bool has_header = false, has_customer = false;
        while (std::getline(f, line)) {
            if (line.find("# AMR Consent v1") != std::string::npos)
                has_header = true;
            if (line.find("customer_id=CUST_TEST_001") != std::string::npos)
                has_customer = true;
        }
        CHECK(has_header);
        CHECK(has_customer);
    }

    // cleanup
    ::system(("rm -rf '" + root + "'").c_str());

    std::cout << "test_consent: passed=" << g_passed
              << " failed=" << g_failed << "\n";
    return g_failed == 0 ? 0 : 1;
}

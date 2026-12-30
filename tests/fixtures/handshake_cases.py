"""The 4-way handshake cases. How to read the frames: tests/fixtures/make_handshake_pcaps.py."""
from __future__ import annotations

from tests.fixtures.make_handshake_pcaps import HandshakeCase, crackable, might_not_crack, not_crackable
from wifit3.dot11.rsn import AKM_802_1X, AKM_FT_PSK, AKM_OWE, AKM_PSK, AKM_PSK_SHA256, AKM_SAE
from wifit3.models import ANoncePattern

RANDOM = ANoncePattern.RANDOM
UNKNOWN = ANoncePattern.UNKNOWN
INCREMENTAL_LE = ANoncePattern.INCREMENTAL_LE
INCREMENTAL_BE = ANoncePattern.INCREMENTAL_BE

# Why hcxpcapngtool --all --nonce-error-corrections=8 writes other ANonces than we do.
OTHER_CONNECTION = "It also writes the ANonce of another connection, which can't crack: the replay counter doesn't fit the M2."
FURTHER_AWAY = "It also writes the ANonce of another connection. Ours is closer in time."
ONE_IS_ENOUGH = "It writes both ANonces. Nonce correction reaches one from the other."
M1_AFTER_THE_M2 = "It writes the ANonce of the M1 just after the M2. That M1 can be the next connection's, so we wait for an M3."
AKM_NOT_REPORTED = "It writes nothing. We report the handshake as not crackable, and write nothing either."

CASES = [
    # ----- The same ANonce before and after the M2 -----
    HandshakeCase("random_m1_m2_m3_m4", RANDOM, """
        0.00  M1 c1 A
        0.01  M2 c1 A
        0.02  M3 c2 A
        0.03  M4 c2 A
        """, (crackable("A", accepted=True),)),
    HandshakeCase("random_m1_m2_m3", RANDOM, """
        0.00  M1 c1 A
        0.01  M2 c1 A
        0.02  M3 c2 A
        0.03 (M4 c2 A)
        """, (crackable("A", accepted=True),)),
    HandshakeCase("random_m1_m2_m1_resent", RANDOM, """
        0.00  M1 c1 A
        0.01  M2 c1 A
        1.00  M1 c2 A
        """, (crackable("A"),)),
    HandshakeCase("random_wrong_password_every_m1_answered", RANDOM, """
        0.00  M1 c1 A
        0.01  M2 c1 A password=wrong
        1.00  M1 c2 A
        1.01  M2 c2 A password=wrong
        2.00  M1 c3 A
        2.01  M2 c3 A password=wrong
        3.00  M1 c4 A
        3.01  M2 c4 A password=wrong
        """, (crackable("A"),)),
    HandshakeCase("random_new_snonce_for_every_m1", RANDOM, """
        0.00  M1 c0 A
        0.01  M2 c0 A snonce=1
        1.00  M1 c1 A
        1.01  M2 c1 A snonce=2
        2.00  M1 c2 A
        2.01  M2 c2 A snonce=3
        2.02  M3 c3 A
        """, (crackable("A", accepted=True),)),
    HandshakeCase("random_m2_resent_after_the_m3", RANDOM, """
        0.00 (M1 c1 A)
        0.01  M2 c1 A
        0.02  M3 c2 A
        0.03  M2 c1 A
        0.04  M4 c2 A
        """, (crackable("A", accepted=True),)),
    HandshakeCase("random_two_connections_nothing_missed", RANDOM, """
        0.00  M1 c1 A
        0.01  M2 c1 A
        0.02  M3 c2 A
        0.03  M4 c2 A
        0.50  M1 c1 B
        0.51  M2 c1 B
        0.52  M3 c2 B
        0.53  M4 c2 B
        """, (crackable("A", accepted=True), crackable("B", accepted=True))),

    # ----- One ANonce, on one side of the M2 -----
    HandshakeCase("random_m1_m2", RANDOM, """
        0.00  M1 c1 A
        0.01  M2 c1 A
        """, (might_not_crack("A"),)),
    HandshakeCase("random_m1_m2_missed_m3_m4", RANDOM, """
        0.00  M1 c1 A
        0.01  M2 c1 A
        0.02 (M3 c2 A)
        0.03  M4 c2 A
        """, (might_not_crack("A", accepted=True),)),
    HandshakeCase("random_wrong_password_then_m1_and_m4_of_a_new_connection", RANDOM, """
        0.00  M1 c1 A
        0.01  M2 c1 A password=wrong
        0.30  M1 c1 B
        0.31 (M2 c1 B)
        0.32 (M3 c2 B)
        0.33  M4 c2 B
        """, (might_not_crack("A"),),
        hcx_difference=FURTHER_AWAY),
    HandshakeCase("random_missed_m1_m2_m3_m4", RANDOM, """
        0.00 (M1 c1 A)
        0.01  M2 c1 A
        0.02  M3 c2 A
        0.03  M4 c2 A
        """, (might_not_crack("A", accepted=True),)),
    HandshakeCase("random_missed_m1_m2_m1_resent", RANDOM, """
        0.00 (M1 c1 A)
        0.01  M2 c1 A
        1.00  M1 c2 A
        """, (might_not_crack("A"),)),
    HandshakeCase("random_m1_then_three_missed_m1s_m2", RANDOM, """
        0.00  M1 c1 A
        1.00 (M1 c2 A)
        2.00 (M1 c3 A)
        3.00 (M1 c4 A)
        3.01  M2 c4 A
        """, (might_not_crack("A"),)),
    HandshakeCase("random_m1_then_eight_missed_m1s_m2", RANDOM, """
        0.00  M1 c1 A
        1.00 (M1 c2 A)
        2.00 (M1 c3 A)
        3.00 (M1 c4 A)
        4.00 (M1 c5 A)
        5.00 (M1 c6 A)
        6.00 (M1 c7 A)
        7.00 (M1 c8 A)
        8.00 (M1 c9 A)
        8.01  M2 c9 A
        """, ()),
    HandshakeCase("random_only_m1_and_m3", RANDOM, """
        0.00  M1 c1 A
        0.01 (M2 c1 A)
        0.02  M3 c2 A
        """, ()),
    HandshakeCase("random_only_m2_and_m4", RANDOM, """
        0.00 (M1 c1 A)
        0.01  M2 c1 A
        0.02 (M3 c2 A)
        0.03  M4 c2 A
        """, ()),

    # ----- Two different ANonces around the M2 -----
    HandshakeCase("random_m1_missed_m2_and_new_m1_then_m2_of_the_new_connection", RANDOM, """
        0.00  M1 c1 A
        0.01 (M2 c1 A)
        0.30 (M1 c1 B)
        0.31  M2 c1 B
        """, (might_not_crack("A", cracks=False),)),
    HandshakeCase("random_m1_missed_m2_and_new_m1_then_m2_and_m3_of_the_new_connection", RANDOM, """
        0.00  M1 c1 A
        0.01 (M2 c1 A)
        0.30 (M1 c1 B)
        0.31  M2 c1 B
        0.32  M3 c2 B
        """, (might_not_crack("B", accepted=True),),
        hcx_difference=FURTHER_AWAY),
    HandshakeCase("random_m1_m2_missed_m3_then_new_connection", RANDOM, """
        0.00  M1 c1 A
        0.01  M2 c1 A
        0.02 (M3 c2 A)
        0.40  M1 c1 B
        """, (might_not_crack("A"),),
        hcx_difference=OTHER_CONNECTION),
    HandshakeCase("random_m1_m2_missed_then_m3_of_the_new_connection", RANDOM, """
        0.00  M1 c1 A
        0.01  M2 c1 A
        0.02 (M3 c2 A)
        0.40 (M1 c1 B)
        0.41 (M2 c1 B)
        0.42  M3 c2 B
        """, (might_not_crack("A"),),
        hcx_difference=FURTHER_AWAY),
    HandshakeCase("random_m3_missed_m1_m2_m3", RANDOM, """
        0.00  M3 c2 A
        0.40 (M1 c1 B)
        0.41  M2 c1 B
        0.42  M3 c2 B
        """, (might_not_crack("B", accepted=True),),
        hcx_difference=OTHER_CONNECTION),
    HandshakeCase("random_m3_missed_m1_m2", RANDOM, """
        0.00  M3 c2 A
        0.40 (M1 c1 B)
        0.41  M2 c1 B
        """, (),
        hcx_difference=OTHER_CONNECTION),
    HandshakeCase("random_new_anonce_for_every_m1_missed_m1", RANDOM, """
        0.00  M1 c1 A
        1.00 (M1 c2 B)
        1.01  M2 c2 B
        1.02  M3 c3 B
        """, (might_not_crack("B", accepted=True),),    # https://github.com/ZerBea/hcxtools/issues/281
        hcx_difference="It also writes A. The M3 fits the M2 exactly, so A isn't needed."),
    HandshakeCase("random_new_anonce_for_every_m1", RANDOM, """
        0.00  M1 c1 A
        1.00  M1 c2 B
        1.01  M2 c2 B
        1.02  M3 c3 B
        """, (crackable("B", accepted=True),),
        hcx_difference=OTHER_CONNECTION),
    HandshakeCase("random_new_anonce_for_every_m1_late_m2", RANDOM, """
        0.00  M1 c1 A
        1.00  M1 c2 B
        1.01  M2 c1 A
        1.02 (M2 c2 B)
        1.03  M3 c3 B
        """, (might_not_crack("A"), might_not_crack("B", cracks=False))),
    HandshakeCase("random_late_m2_after_a_resent_m1", RANDOM, """
        0.00  M1 c1 A
        0.10  M1 c2 A
        0.11  M2 c1 A
        1.10  M1 c3 A
        """, (crackable("A"),)),

    # ----- A client with an old password that never stops trying, with about half the frames missed -----
    HandshakeCase("random_old_password_m2_with_a_lower_counter_than_the_last_m1", RANDOM, """
        0.00  M1 c1 A
        1.00  M1 c2 A
        2.00  M1 c3 A
        3.00  M1 c4 A
        6.20 (M1 c1 B)
        7.20 (M1 c2 B)
        7.21  M2 c2 B password=wrong
        8.20  M1 c3 B
        """, (might_not_crack("B"),),
        hcx_difference=OTHER_CONNECTION),
    HandshakeCase("random_old_password_only_the_previous_connections_m1", RANDOM, """
        0.00  M1 c1 A
        3.00  M1 c4 A
        6.20 (M1 c1 B)
        6.21  M2 c1 B password=wrong
        """, (),
        hcx_difference=OTHER_CONNECTION),
    HandshakeCase("random_old_password_only_the_next_connections_m1", RANDOM, """
        0.00 (M1 c1 A)
        0.01  M2 c1 A password=wrong
        6.20 (M1 c1 B)
        7.20  M1 c2 B
        """, ()),
    HandshakeCase("random_old_password_m2s_between_missed_m1s", RANDOM, """
        0.00 (M1 c1 A)
        0.01  M2 c1 A password=wrong
        1.00  M1 c2 A
        2.00 (M1 c3 A)
        3.00  M1 c4 A
        3.01  M2 c4 A password=wrong
        6.20  M1 c1 B
        7.20 (M1 c2 B)
        8.20 (M1 c3 B)
        8.21  M2 c3 B password=wrong
        12.4 (M1 c1 C)
        13.4 (M1 c2 C)
        13.41 M2 c2 C password=wrong
        15.4  M1 c4 C
        """, (might_not_crack("A"), might_not_crack("B"), might_not_crack("C"))),

    # ----- Heard in real recordings -----
    HandshakeCase("random_m1_resent_after_a_tenth_of_a_second", RANDOM, """
        0.00  M1 c1 A
        0.10  M1 c2 A
        0.12  M2 c2 A
        """, (might_not_crack("A"),)),
    HandshakeCase("random_m2_answers_the_missed_m1_before_the_last_one", RANDOM, """
        0.00 (M1 c1 A)
        0.10  M1 c2 A
        0.12  M2 c1 A
        """, (might_not_crack("A"),)),
    HandshakeCase("random_m3_two_higher_than_the_m2", RANDOM, """
        0.00  M1 c1 A
        0.01  M2 c1 A snonce=1
        1.30 (M1 c2 A)
        1.31 (M2 c2 A snonce=2)
        1.32  M3 c3 A
        """, (crackable("A", accepted=True),)),
    HandshakeCase("random_missed_m3_then_the_resent_m3", RANDOM, """
        0.00 (M1 c0 A)
        0.01  M2 c0 A
        0.02 (M3 c1 A)
        0.95  M3 c2 A
        """, (might_not_crack("A"),)),
    HandshakeCase("random_m3_resent_for_nine_seconds", RANDOM, """
        0.00 (M1 c0 A)
        0.01  M2 c0 A
        0.02 (M3 c1 A)
        8.61  M3 c10 A
        """, ()),
    HandshakeCase("random_m1_heard_after_its_m2", RANDOM, """
        0.000 (M1 c1 A)
        0.002  M2 c1 A
        0.007  M1 c1 A
        """, (),
        hcx_difference=M1_AFTER_THE_M2, only_hcx_cracks=True),
    HandshakeCase("random_m1_m2_and_seven_ms_later_the_next_connections_m1", RANDOM, """
        0.000  M1 c1 A
        0.070  M2 c1 A
        0.077  M1 c1 B
        """, (might_not_crack("A"),),
        hcx_difference=FURTHER_AWAY),
    HandshakeCase("random_missed_m1_m2_and_seven_ms_later_the_next_connections_m1", RANDOM, """
        0.000 (M1 c1 A)
        0.070  M2 c1 A
        0.077  M1 c1 B
        """, (),
        hcx_difference=M1_AFTER_THE_M2),
    HandshakeCase("random_m1_and_m3_heard_after_m2_and_m4", RANDOM, """
        0.000 (M1 c1 A)
        0.002  M2 c1 A
        0.004 (M3 c2 A)
        0.006  M4 c2 A
        0.008  M1 c1 A
        0.010  M3 c2 A
        """, (might_not_crack("A", accepted=True),)),
    HandshakeCase("random_m3_heard_after_its_m4", RANDOM, """
        0.000 (M1 c0 A)
        0.002  M2 c0 A
        0.004 (M3 c1 A)
        0.006  M4 c1 A
        0.011  M3 c1 A
        """, (might_not_crack("A", accepted=True),)),
    HandshakeCase("random_m1_m4_with_the_clients_nonce_m3_resent", RANDOM, """
        0.00  M1 c1 A
        0.01 (M2 c1 A)
        0.02 (M3 c2 A)
        0.03  M4 c2 A nonce=client
        1.02  M3 c3 A
        """, (crackable("A", accepted=True),)),
    HandshakeCase("random_quick_reconnect_m1_m2_then_m1_m2_m3_m4", RANDOM, """
        0.000  M1 c1 A
        0.004  M2 c1 A
        0.439  M1 c1 B
        0.445  M2 c1 B
        0.450  M3 c2 B
        0.455  M4 c2 B
        """, (might_not_crack("A"), crackable("B", accepted=True))),
    HandshakeCase("random_quick_reconnect_counter_goes_on_missed_m1", RANDOM, """
        0.00  M1 c3 A
        0.01  M2 c3 A
        0.02  M3 c4 A
        0.81 (M1 c4 B)
        0.82  M2 c4 B
        0.83  M3 c5 B
        0.84  M4 c5 B
        """, (crackable("A", accepted=True), might_not_crack("B", accepted=True))),
    HandshakeCase("random_reconnect_after_unanswered_m1s", RANDOM, """
        0.00  M1 c6 A
        0.54  M1 c0 B
        0.55  M2 c0 B
        """, (might_not_crack("B"),),
        hcx_difference=OTHER_CONNECTION),
    HandshakeCase("random_new_anonce_for_every_m1_missed_m1_same_snonce", RANDOM, """
        0.00  M1 c1 A
        1.03  M1 c2 B
        1.04  M2 c2 B snonce=1
        2.07 (M1 c3 C)
        2.08  M2 c3 C snonce=1
        """, (might_not_crack("B"),),
        hcx_difference="It also writes A, which neither M2 answers."),
    HandshakeCase("random_m1_m1_of_the_next_connection_m3", RANDOM, """
        0.00  M1 c1 A
        0.55  M1 c1 B
        0.56 (M2 c1 B)
        0.57  M3 c2 B
        """, ()),
    HandshakeCase("incremental_le_wrong_password_then_the_right_one", INCREMENTAL_LE, """
        0.00  M1 c0 A
        0.01  M2 c0 A password=wrong
        1.00  M1 c1 A
        1.01  M2 c1 A password=wrong
        2.00  M1 c2 A
        13.0  M1 c0 A+1
        13.01 M2 c0 A+1
        13.02 M3 c1 A+1
        """, (crackable("A"), crackable("A+1", accepted=True))),

    # ----- Where hcxpcapngtool or the counters can't tell -----
    HandshakeCase("random_new_anonce_with_the_same_counter_first_one_answered", RANDOM, """
        0.00  M1 c1 A
        1.00  M1 c1 B
        1.01  M2 c1 A
        """, (might_not_crack("B", cracks=False),),
        hcx_difference="It writes both ANonces. We only try the last one: the first is nearly always another connection's.",
        only_hcx_cracks=True),
    HandshakeCase("random_two_aps_with_the_same_mac", RANDOM, """
        0.000  M1 c1 A
        0.002  M1 c1 B
        0.004  M2 c1 A
        0.006  M2 c1 B
        """, (might_not_crack("B", cracks=False),),
        hcx_difference="It writes every pair: two right ones and two wrong ones.",
        only_hcx_cracks=True),
    HandshakeCase("random_next_m1_is_closer_to_the_m2_than_its_own", RANDOM, """
        0.00  M1 c1 A
        1.00  M2 c1 A
        1.20  M1 c1 B
        """, (might_not_crack("A"),),
        hcx_difference=OTHER_CONNECTION),
    HandshakeCase("random_old_m1_fits_better_than_the_right_m3", RANDOM, """
        0.00  M1 c1 A
        0.40 (M1 c1 B)
        0.50 (M1 c2 B)
        0.52  M2 c1 B
        0.53  M3 c3 B
        """, (might_not_crack("B"), might_not_crack("A", cracks=False))),
    HandshakeCase("random_same_anonce_again_wrong_password_first", RANDOM, """
        0.00  M1 c1 A
        0.01  M2 c1 A snonce=1 password=wrong
        1.00  M1 c1 A
        1.01  M2 c1 A snonce=2
        1.02  M3 c2 A
        """, (crackable("A", accepted=True),)),
    HandshakeCase("random_wrong_password_then_the_next_connections_m3", RANDOM, """
        0.00 (M1 c1 A)
        0.01  M2 c1 A password=wrong
        0.50 (M1 c1 B)
        0.51 (M2 c1 B)
        0.52  M3 c2 B
        """, (might_not_crack("B", cracks=False),)),
    HandshakeCase("incremental_le_wrong_password_then_the_next_connections_m3", INCREMENTAL_LE, """
        0.00 (M1 c1 A)
        0.01  M2 c1 A password=wrong
        0.50 (M1 c1 A+1)
        0.51 (M2 c1 A+1)
        0.52  M3 c2 A+1
        """, (might_not_crack("A+1"),)),
    HandshakeCase("incremental_le_new_anonce_with_the_same_counter", INCREMENTAL_LE, """
        0.00  M1 c1 A
        1.00  M1 c1 A+1
        1.01  M2 c1 A
        """, (might_not_crack("A+1"),),
        hcx_difference=ONE_IS_ENOUGH),
    HandshakeCase("incremental_le_m2_then_the_next_connections_m1", INCREMENTAL_LE, """
        0.00 (M1 c1 A)
        0.01  M2 c1 A
        0.50  M1 c1 A+1
        """, (might_not_crack("A+1"),)),
    HandshakeCase("random_m2_without_key_data", RANDOM, """
        0.00  M1 c1 A
        0.01  M2 c1 A key_data=none
        """, (might_not_crack("A"),)),
    HandshakeCase("random_m1_with_an_rsn_element", RANDOM, """
        0.00  M1 c1 A key_data=rsn
        0.01  M2 c1 A
        """, (might_not_crack("A"),),
        hcx_difference="It drops an M1 whose key data isn't a PMKID, and the ANonce with it."),
    HandshakeCase("random_repeater", RANDOM, """
        0.00  M1 c1 A relayed=yes
        0.01  M2 c1 A relayed=yes
        0.02  M3 c2 A relayed=yes
        """, (might_not_crack("A", accepted=True, cracks=False),)),
    HandshakeCase("random_tkip", RANDOM, """
        0.00  M1 c1 A version=1
        0.01  M2 c1 A version=1
        0.02  M3 c2 A version=1
        """, (crackable("A", accepted=True),)),

    # ----- Two APs on one MAC (hcxdumptool answers for every AP), quick reconnects, files without timestamps -----
    HandshakeCase("random_two_aps_with_the_same_mac_m2_counter_above_the_next_m1", RANDOM, """
        0.000  M1 c62000 F
        0.010  M1 c1 A
        0.012  M2 c62000 F
        0.014 (M2 c1 A)
        1.010  M1 c2 A
        """, (might_not_crack("F"),)),
    HandshakeCase("random_two_aps_with_the_same_mac_m2_then_the_other_aps_m1", RANDOM, """
        0.000 (M1 c1 A)
        0.002  M2 c1 A
        0.010  M1 c62000 F
        """, ()),
    HandshakeCase("random_two_aps_with_the_same_mac_m1_then_the_other_aps_m2", RANDOM, """
        0.000  M1 c1 A
        0.010 (M1 c62000 F)
        0.012  M2 c62000 F
        """, ()),
    HandshakeCase("random_two_aps_with_the_same_mac_old_password_nothing_missed", RANDOM, """
        0.000  M1 c62000 F
        0.010  M1 c1 A
        0.012  M2 c62000 F password=wrong
        0.014  M2 c1 A password=wrong
        1.010  M1 c2 A
        1.012  M2 c2 A password=wrong
        """, (might_not_crack("F"), crackable("A"))),
    HandshakeCase("random_m1_resent_after_a_tenth_of_a_second_then_a_reconnect", RANDOM, """
        0.000  M1 c0 A
        0.100 (M1 c1 A)
        0.135  M2 c1 A
        2.000 (M1 c0 B)
        2.010  M2 c0 B
        2.020  M3 c1 B
        """, (might_not_crack("A"), might_not_crack("B", accepted=True))),
    HandshakeCase("random_m2_m1_resent_then_a_quick_reconnect", RANDOM, """
        0.000 (M1 c1 A)
        0.010  M2 c1 A password=wrong
        1.000  M1 c2 A
        1.600 (M1 c1 B)
        1.610  M2 c1 B password=wrong
        """, (might_not_crack("A"),)),
    HandshakeCase("random_older_m1_of_another_connection_with_the_m2s_counter", RANDOM, """
        0.000  M1 c0 A
        0.100  M1 c1 A
        1.200 (M1 c0 B)
        1.300  M1 c1 B
        1.310  M2 c0 B
        """, (might_not_crack("B"),),
        hcx_difference=OTHER_CONNECTION),
    HandshakeCase("random_m2_of_the_next_connection_after_an_m1_and_m3", RANDOM, """
        0.000  M1 c1 A
        0.140 (M2 c1 A)
        0.150  M3 c2 A
        1.020 (M1 c1 B)
        1.030  M2 c1 B
        1.850  M1 c2 B
        """, (might_not_crack("B"),),
        hcx_difference=OTHER_CONNECTION),
    HandshakeCase("random_missed_m2_then_its_wifi_retry_after_the_m3", RANDOM, """
        0.000  M1 c1 A
        0.010 (M2 c1 A)
        0.015  M3 c2 A
        0.020  M2 c1 A
        """, (might_not_crack("A"),)),
    HandshakeCase("random_m2_then_the_next_connections_m3_three_seconds_later", RANDOM, """
        0.000 (M1 c1 A)
        0.010  M2 c1 A
        0.020 (M3 c2 A)
        3.000 (M1 c1 B)
        3.010 (M2 c1 B)
        3.020  M3 c2 B
        """, (might_not_crack("B", cracks=False),)),
    HandshakeCase("random_m3_heard_before_its_m2", RANDOM, """
        0.000 (M1 c0 A)
        0.100 (M1 c1 A)
        0.110 (M2 c0 A)
        0.120  M3 c2 A
        0.130  M2 c1 A
        """, (might_not_crack("A"),)),
    HandshakeCase("random_all_times_zero", RANDOM, """
        0  M2 c1 A
        0  M2 c1 B
        0  M3 c2 B
        """, (might_not_crack("B", accepted=True),)),
    HandshakeCase("random_m2_four_counters_below_the_last_m1", RANDOM, """
        0.000  M1 c5 A
        0.900 (M1 c1 B)
        0.910  M2 c1 B password=wrong
        """, (),
        hcx_difference=OTHER_CONNECTION),
    HandshakeCase("incremental_le_second_m2_after_the_m3", INCREMENTAL_LE, """
        0.000  M1 c0 A
        0.100 (M1 c1 A)
        0.110  M2 c0 A
        0.120  M3 c2 A
        0.150  M2 c1 A
        4.000  M1 c0 A+1
        """, (crackable("A", accepted=True),),
        hcx_difference=ONE_IS_ENOUGH),
    HandshakeCase("random_new_anonce_for_every_m1_late_m2_missed_m1", RANDOM, """
        0.00 (M1 c1 A)
        1.00  M1 c2 B
        1.01  M2 c1 A
        1.02 (M2 c2 B)
        1.03  M3 c3 B
        """, (might_not_crack("B", cracks=False),)),
    HandshakeCase("random_new_snonce_for_the_m1_the_ap_resent_before_its_m3", RANDOM, """
        0.00  M1 c1 A
        0.10  M1 c2 A
        0.11  M2 c1 A snonce=1
        0.12  M3 c3 A
        0.13  M2 c2 A snonce=2
        1.12  M3 c4 A
        """, (crackable("A", accepted=True),)),
    HandshakeCase("unknown_incremental_ap_restarted", UNKNOWN, """
        0.00  M1 c1 B
        30.0  M1 c1 A
        31.0  M2 c1 A+1
        40.0  M1 c1 A+9
        """, (might_not_crack("A"),)),

    # ----- Incremental ANonces: nonce correction reaches 4 up and 4 down -----
    HandshakeCase("incremental_le_m1_missed_m1_m2_of_the_next_connection", INCREMENTAL_LE, """
        0.00  M1 c1 A
        0.01 (M2 c1 A)
        0.40 (M1 c1 A+1)
        0.41  M2 c1 A+1
        """, (might_not_crack("A"),)),
    HandshakeCase("incremental_be_m1_missed_m1_m2_of_the_next_connection", INCREMENTAL_BE, """
        0.00  M1 c1 A
        0.01 (M2 c1 A)
        0.40 (M1 c1 A+1)
        0.41  M2 c1 A+1
        """, (might_not_crack("A"),)),
    HandshakeCase("incremental_le_m3_then_m2_of_the_next_connection", INCREMENTAL_LE, """
        0.00  M3 c1 A
        4.10 (M1 c0 A+1)
        4.16  M2 c0 A+1
        """, (might_not_crack("A"),)),
    HandshakeCase("incremental_le_m1_m2_four_connections_later", INCREMENTAL_LE, """
        0.00  M1 c1 A
        2.00 (M1 c1 A+4)
        2.01  M2 c1 A+4
        """, (might_not_crack("A"),)),
    HandshakeCase("incremental_le_m1_m2_five_connections_later", INCREMENTAL_LE, """
        0.00  M1 c1 A
        2.00 (M1 c1 A+5)
        2.01  M2 c1 A+5
        """, (might_not_crack("A", cracks=False),)),
    HandshakeCase("incremental_le_m1_six_seconds_before_the_m2", INCREMENTAL_LE, """
        0.00  M1 c5 A
        6.00 (M1 c1 A+1)
        6.01  M2 c1 A+1
        """, ()),
    HandshakeCase("incremental_le_m1_six_seconds_after_the_m2", INCREMENTAL_LE, """
        0.00 (M1 c1 A)
        0.01  M2 c1 A
        6.00  M1 c1 A+1
        """, ()),
    HandshakeCase("incremental_le_m2_then_the_next_two_connections_m1s", INCREMENTAL_LE, """
        0.00 (M1 c1 A)
        0.01  M2 c1 A
        0.50  M1 c1 A+1
        1.00  M1 c1 A+2
        """, (might_not_crack("A+1"),),
        hcx_difference=ONE_IS_ENOUGH),
    HandshakeCase("incremental_le_new_snonce_for_every_m1", INCREMENTAL_LE, """
        0.00  M1 c1 A
        0.01  M2 c1 A snonce=1
        1.00  M1 c2 A
        1.01  M2 c2 A snonce=2
        1.02  M3 c3 A
        """, (crackable("A", accepted=True),)),
    HandshakeCase("incremental_le_new_anonce_for_every_m1_eight_missed", INCREMENTAL_LE, """
        0.00  M1 c1 A
        0.50 (M1 c2 A+1)
        1.00 (M1 c3 A+2)
        1.50 (M1 c4 A+3)
        2.00 (M1 c5 A+4)
        2.50 (M1 c6 A+5)
        3.00 (M1 c7 A+6)
        3.50 (M1 c8 A+7)
        4.00 (M1 c9 A+8)
        4.01  M2 c9 A+8
        """, (might_not_crack("A", cracks=False),)),
    HandshakeCase("incremental_le_anonces_two_apart_around_the_m2", INCREMENTAL_LE, """
        0.00  M1 c1 A
        0.40 (M1 c1 A+1)
        0.41  M2 c1 A+1
        0.80  M3 c2 A+2     # the next connection's, but 0.39 s is close enough to count as accepted
        """, (might_not_crack("A+2", accepted=True),),
        hcx_difference=ONE_IS_ENOUGH),
    HandshakeCase("incremental_le_anonces_far_apart_around_the_m2", INCREMENTAL_LE, """
        0.00  M1 c1 A
        0.40 (M1 c1 A+30)
        0.41  M2 c1 A+30
        0.42  M3 c2 A+30
        """, (might_not_crack("A+30", accepted=True),),
        hcx_difference=FURTHER_AWAY),

    # ----- The AP's ANonce pattern isn't known -----
    HandshakeCase("unknown_m1_m2", UNKNOWN, """
        0.00  M1 c1 A
        0.01  M2 c1 A
        """, (might_not_crack("A"),)),
    HandshakeCase("unknown_m1_m2_m3", UNKNOWN, """
        0.00  M1 c1 A
        0.01  M2 c1 A
        0.02  M3 c2 A
        """, (crackable("A", accepted=True),)),
    HandshakeCase("unknown_m3_then_m2_of_the_next_connection", UNKNOWN, """
        0.00  M3 c2 A
        0.40 (M1 c1 B)
        0.41  M2 c1 B
        """, (),
        hcx_difference=OTHER_CONNECTION),
    HandshakeCase("unknown_until_the_last_frame_shows_random_anonces", UNKNOWN, """
        0.00  M1 c1 A
        0.01  M2 c1 A
        30.0  M1 c1 B
        """, (might_not_crack("A"),)),

    # ----- M4 with the client's nonce -----
    HandshakeCase("random_m3_m4_with_the_clients_nonce", RANDOM, """
        0.00 (M1 c1 A)
        0.01 (M2 c1 A)
        0.02  M3 c2 A
        0.03  M4 c2 A nonce=client
        """, (might_not_crack("A", accepted=True),)),
    HandshakeCase("random_m1_m4_with_the_clients_nonce", RANDOM, """
        0.00  M1 c1 A
        0.01 (M2 c1 A)
        0.02 (M3 c2 A)
        0.03  M4 c2 A nonce=client
        """, (might_not_crack("A", accepted=True),)),
    HandshakeCase("random_m1_m2_m3_m4_with_the_clients_nonce", RANDOM, """
        0.00  M1 c1 A
        0.01  M2 c1 A
        0.02  M3 c2 A
        0.03  M4 c2 A nonce=client
        """, (crackable("A", accepted=True),)),
    HandshakeCase("random_m3_m4_with_the_clients_nonce_six_seconds_later", RANDOM, """
        0.00  M3 c2 A
        6.00  M4 c2 A nonce=client
        """, ()),
    HandshakeCase("random_m3_m4_with_the_clients_nonce_without_a_mic", RANDOM, """
        0.00  M3 c2 A
        0.01  M4 c2 A nonce=client mic=no
        """, ()),
    HandshakeCase("random_sae_m1_m2_m4_with_the_clients_nonce", RANDOM, """
        0.00  M1 c1 A
        0.01  M2 c1 A
        0.02 (M3 c2 A)
        0.03  M4 c2 A nonce=client
        """, (not_crackable("A", accepted=True),), akms=(AKM_SAE,),
        hcx_difference=AKM_NOT_REPORTED),
    HandshakeCase("random_m3_m4_without_a_nonce", RANDOM, """
        0.00 (M1 c1 A)
        0.01 (M2 c1 A)
        0.02  M3 c2 A
        0.03  M4 c2 A
        """, ()),

    # ----- Damaged frames -----
    HandshakeCase("random_m2_cut_off", RANDOM, """
        0.00  M1 c1 A
        0.01  M2 c1 A cut=10
        0.02  M3 c2 A
        """, ()),
    HandshakeCase("random_m2_without_a_mic", RANDOM, """
        0.00  M1 c1 A
        0.01  M2 c1 A mic=no
        0.02  M3 c2 A
        """, ()),
    HandshakeCase("random_m2_with_a_zero_nonce", RANDOM, """
        0.00  M1 c1 A
        0.01  M2 c1 A nonce=zero
        0.02  M3 c2 A
        """, ()),
    HandshakeCase("random_m1_with_a_zero_nonce", RANDOM, """
        0.00  M1 c1 A nonce=zero
        0.01  M2 c1 A
        """, (),
        hcx_difference="It writes the zero ANonce."),

    # ----- Two clients at once -----
    HandshakeCase("random_two_clients_at_once", RANDOM, """
        0.00  M1 c1 A client=1
        0.01  M1 c1 B client=2
        0.02  M2 c1 A client=1
        0.03  M2 c1 B client=2
        0.04  M3 c2 A client=1
        0.05  M3 c2 B client=2
        """, (crackable("A", accepted=True), crackable("B", accepted=True))),

    # ----- What the AP and client agreed on -----
    HandshakeCase("random_psk_sha256", RANDOM, """
        0.00  M1 c1 A
        0.01  M2 c1 A
        0.02  M3 c2 A
        """, (crackable("A", accepted=True),), akms=(AKM_PSK_SHA256,)),
    HandshakeCase("random_ft_psk", RANDOM, """
        0.00  M1 c1 A
        0.01  M2 c1 A
        0.02  M3 c2 A
        """, (crackable("A", accepted=True),), akms=(AKM_FT_PSK,)),
    HandshakeCase("random_ft_psk_without_the_r0khid", RANDOM, """
        0.00  M1 c1 A
        0.01  M2 c1 A r0khid=no
        0.02  M3 c2 A
        """, (not_crackable("A", accepted=True),), akms=(AKM_FT_PSK,),
        hcx_difference=AKM_NOT_REPORTED),
    HandshakeCase("random_sae", RANDOM, """
        0.00  M1 c1 A
        0.01  M2 c1 A
        0.02  M3 c2 A
        """, (not_crackable("A", accepted=True),), akms=(AKM_SAE,),
        hcx_difference=AKM_NOT_REPORTED),
    HandshakeCase("random_psk_client_of_a_psk_and_sae_ap", RANDOM, """
        0.00  M1 c1 A
        0.01  M2 c1 A
        0.02  M3 c2 A
        """, (crackable("A", accepted=True),), akms=(AKM_PSK, AKM_SAE)),
    HandshakeCase("random_sae_client_of_a_psk_and_sae_ap", RANDOM, """
        0.00  M1 c1 A akm=8
        0.01  M2 c1 A akm=8
        0.02  M3 c2 A akm=8
        """, (not_crackable("A", accepted=True),), akms=(AKM_PSK, AKM_SAE),
        hcx_difference=AKM_NOT_REPORTED),
    HandshakeCase("random_m2_names_two_akms", RANDOM, """
        0.00  M1 c1 A version=2
        0.01  M2 c1 A version=2 akm=8 rsn=2_8
        0.02  M3 c2 A version=2 akm=8
        """, (not_crackable("A", accepted=True),), akms=(AKM_PSK, AKM_SAE)),
    HandshakeCase("random_owe", RANDOM, """
        0.00  M1 c1 A
        0.01  M2 c1 A
        0.02  M3 c2 A
        """, (not_crackable("A", accepted=True),), akms=(AKM_OWE,),
        hcx_difference=AKM_NOT_REPORTED),
    HandshakeCase("random_enterprise", RANDOM, """
        0.00  M1 c1 A version=2
        0.01  M2 c1 A version=2
        0.02  M3 c2 A version=2
        """, (not_crackable("A", accepted=True),), akms=(AKM_802_1X,),
        hcx_difference=AKM_NOT_REPORTED),
]

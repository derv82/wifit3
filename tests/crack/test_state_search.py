from wifit3.crack.state_search import rand_and_mask, recover_state, scalar_of


def test_recover_state_finds_an_mt3000_state_from_its_scalar():
    rand, mask = rand_and_mask(0x1E1BB039)
    assert recover_state(scalar_of(rand, mask)) == 0x1E1BB039

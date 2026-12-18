NVCC = nvcc
CXX ?= g++
ARCH ?= native
NVCCFLAGS += -O3 -std=c++14 -arch=$(ARCH) --compiler-options -Wall,-Wextra
CXXFLAGS += -O3 -march=native -std=c++14 -Wall -Wextra
INC = `pkg-config --cflags libgcrypt`
LIBS = `pkg-config --libs libgcrypt` -lgcrypt -lnvrtc -lcuda

.PHONY: all clean

all: gpg-fingerprint-filter-gpu

ed25519_fast.o: ed25519_fast.cpp ed25519_fast.hpp
	$(CXX) -c -o $@ $(CXXFLAGS) ed25519_fast.cpp

key_test_sha1.o: key_test_sha1.cu
	$(NVCC) -c -o $@ $(NVCCFLAGS) $(INC) $^

key_test_pattern.o: key_test_pattern.cpp
	$(NVCC) -c -o $@ $(NVCCFLAGS) $(INC) $^

key_test.o: key_test.cpp
	$(NVCC) -c -o $@ $(NVCCFLAGS) $(INC) $^

gpg_helper.o: gpg_helper.cpp ed25519_fast.hpp
	$(NVCC) -c -o $@ $(NVCCFLAGS) $(INC) gpg_helper.cpp

gpg-fingerprint-filter-gpu: main.cpp key_test.o key_test_sha1.o key_test_pattern.o gpg_helper.o ed25519_fast.o
	$(NVCC) -o $@ $(NVCCFLAGS) $(LIBS) $(INC) $^

clean:
	-rm -f *.o gpg-fingerprint-filter-gpu

#!/bin/bash

# © 2024 Nokia
# Licensed under the Apache License 2.0
# SPDX-License-Identifier: Apache-2.0

gramine-sgx-sign \
      --key $1 \
      --manifest $2 \
      --output $3
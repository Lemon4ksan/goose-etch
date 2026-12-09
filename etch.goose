// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Pure-Goose, zero-allocation audio and image metadata library.
namespace etch;

import std;
import core.types;
import core.encoding;
import core.tag_bag;
import id3.id3v1;
import id3.id3v2;
import riff.riff_tags;
import flac.flac;
import ogg.ogg;
import mp4.mp4_tags;
import ebml.ebml_tags;
import image.exif;
import image.jpeg;
import image.png;
import api.etch_api;

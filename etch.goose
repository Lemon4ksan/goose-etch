// SPDX-License-Identifier: Apache-2.0
// Copyright (c) 2026 Lemon4ksan

// Pure-Goose, zero-allocation audio and image metadata library.
namespace etch;

import std;
import core.types;
import core.encoding;
import core.inflate;
import core.tag_bag;
import id3.id3v1;
import id3.id3v2;
import id3.apev2;
import riff.riff_tags;
import riff.aiff_tags;
import asf.asf_tags;
import flac.flac;
import ogg.ogg;
import ebml.ebml_tags;
import image.exif;
import image.jpeg;
import image.png;
import image.gif_svg_jxl;
import mp4.mp4_tags;
import api.etch_api;
